import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { HarnessError, WorkspaceIdSchema } from '@cloud-harness/contracts';
import {
  AccountAdmissionService,
  classifyProviderFailure,
  RuntimeAccountStore,
  type AccountActorContext
} from '../src/agent-runtimes/index.js';

const dbs: DatabaseSync[] = [];
afterEach(() => {
  for (const db of dbs.splice(0)) db.close();
});

const WS_ALLOWED = WorkspaceIdSchema.parse('ws_0123456789abcdef01234567');
const WS_OTHER = WorkspaceIdSchema.parse('ws_fedcba9876543210fedcba98');

function createFixture() {
  const db = new DatabaseSync(':memory:');
  dbs.push(db);
  const store = new RuntimeAccountStore(db);
  const admission = new AccountAdmissionService(store);
  return { store, admission };
}

describe('RuntimeAccountStore & AccountAdmissionService (#717)', () => {
  it('enforces strict Personal vs Team RBAC: org admins cannot view, modify, pool, or admit another member personal account', () => {
    const { store, admission } = createFixture();
    const alice: AccountActorContext = { principalId: 'user-alice', organizationMemberIds: ['org_acme'] };
    const orgAdmin: AccountActorContext = { principalId: 'user-admin', organizationAdminIds: ['org_acme'] };
    const bob: AccountActorContext = { principalId: 'user-bob', organizationMemberIds: ['org_acme'] };

    const alicePersonal = store.createAccount(alice, {
      label: 'Alice Personal Key',
      provider: 'anthropic',
      ownership: 'personal',
      authMethod: 'api_key',
      billingClass: 'api_billed',
      credentialRef: 'rcred_alice_personal'
    });

    const orgShared = store.createAccount(orgAdmin, {
      label: 'Acme Org API',
      provider: 'anthropic',
      ownership: 'organization',
      organizationId: 'org_acme',
      allowedMemberPrincipalIds: ['user-alice'],
      allowedProjectIds: ['prj_alpha_001'],
      allowedWorkspaceIds: [WS_ALLOWED],
      authMethod: 'api_key',
      billingClass: 'api_billed',
      credentialRef: 'rcred_acme_org'
    });

    // Org admin CANNOT see, read, revoke, or admit Alice's personal account
    expect(store.listVisibleAccounts(orgAdmin).map((a) => a.accountId)).toEqual([orgShared.accountId]);
    expect(() => store.getAccount(orgAdmin, alicePersonal.accountId)).toThrowError(HarnessError);
    expect(() => store.updateAccountStatus(orgAdmin, alicePersonal.accountId, 'revoked')).toThrowError(HarnessError);

    const adminPreviewAlice = admission.previewRoute({
      actor: orgAdmin,
      hostingMode: 'self_hosted',
      provider: 'anthropic',
      accountId: alicePersonal.accountId
    });
    expect(adminPreviewAlice.admitted).toBe(false);
    expect(adminPreviewAlice.denialCode).toBe('POLICY_DENIED');

    // Bob (org member without explicit grant) is denied access to orgShared
    expect(store.listVisibleAccounts(bob)).toEqual([]);
    const bobPreview = admission.previewRoute({
      actor: bob,
      hostingMode: 'self_hosted',
      provider: 'anthropic',
      accountId: orgShared.accountId,
      projectId: 'prj_alpha_001',
      workspaceId: WS_ALLOWED
    });
    expect(bobPreview.admitted).toBe(false);
    expect(bobPreview.denialCode).toBe('POLICY_DENIED');

    // Alice (explicitly granted) is admitted for allowed project+workspace, denied for other project/workspace
    const aliceOk = admission.admit({
      actor: alice,
      hostingMode: 'self_hosted',
      provider: 'anthropic',
      accountId: orgShared.accountId,
      projectId: 'prj_alpha_001',
      workspaceId: WS_ALLOWED
    });
    expect(aliceOk.accountId).toBe(orgShared.accountId);
    expect(aliceOk.credentialRef).toBe('rcred_acme_org');

    const aliceWrongWs = admission.previewRoute({
      actor: alice,
      hostingMode: 'self_hosted',
      provider: 'anthropic',
      accountId: orgShared.accountId,
      projectId: 'prj_alpha_001',
      workspaceId: WS_OTHER
    });
    expect(aliceWrongWs.admitted).toBe(false);
    expect(aliceWrongWs.denialCode).toBe('POLICY_DENIED');
  });

  it('enforces strict pin authority, ordered preference vs allowlist, cooldown recovery, and quota windows (5h/weekly/stale/unknown)', () => {
    const { store, admission } = createFixture();
    const admin: AccountActorContext = { principalId: 'user-admin', organizationAdminIds: ['org_acme'] };
    const t0 = new Date('2026-12-04T12:00:00.000Z');

    const acctA = store.createAccount(admin, {
      label: 'Primary Key',
      provider: 'openai',
      ownership: 'organization',
      organizationId: 'org_acme',
      authMethod: 'api_key',
      billingClass: 'api_billed',
      credentialRef: 'rcred_openai_a'
    }, t0);
    const acctB = store.createAccount(admin, {
      label: 'Secondary Key',
      provider: 'openai',
      ownership: 'organization',
      organizationId: 'org_acme',
      authMethod: 'api_key',
      billingClass: 'api_billed',
      credentialRef: 'rcred_openai_b'
    }, t0);

    const pool = store.createPool(admin, {
      label: 'OpenAI API Pool',
      ownership: 'organization',
      organizationId: 'org_acme',
      allowedAccountIds: [acctA.accountId, acctB.accountId],
      preferredAccountIds: [acctB.accountId, acctA.accountId],
      pinnedAccountId: null,
      billingPolicy: { allowPaidFallback: false, allowCrossProviderFallback: false, allowSubscriptionRotation: false },
      compatibility: { providers: ['openai'], dataResidency: 'any' }
    }, t0);

    // 1. Ordered preference selects acctB first; missing quota is reported honestly as 'unknown' (not 0).
    const first = admission.previewRoute({
      actor: admin,
      hostingMode: 'self_hosted',
      provider: 'openai',
      poolId: pool.poolId,
      now: t0
    });
    expect(first.admitted).toBe(true);
    expect(first.selectedAccountId).toBe(acctB.accountId);
    expect(first.candidates.find((c) => c.accountId === acctB.accountId)?.quotaFreshness).toBe('unknown');

    // 2. Record fresh 5h quota exhaustion on acctB -> admission falls back to acctA in pool.
    store.recordQuotaObservation(admin, {
      accountId: acctB.accountId,
      scope: 'account',
      modelId: null,
      windowType: '5h',
      used: 100,
      limit: 100,
      remaining: 0,
      resetAt: new Date(t0.getTime() + 60 * 60_000).toISOString(),
      ttlSeconds: 300,
      confidence: 'authoritative',
      source: 'provider_header'
    }, t0);

    const fallback = admission.previewRoute({
      actor: admin,
      hostingMode: 'self_hosted',
      provider: 'openai',
      poolId: pool.poolId,
      now: new Date(t0.getTime() + 60_000)
    });
    expect(fallback.admitted).toBe(true);
    expect(fallback.selectedAccountId).toBe(acctA.accountId);
    expect(fallback.candidates.find((c) => c.accountId === acctB.accountId)?.rejectionCode).toBe('QUOTA_EXHAUSTED');

    // 3. Strict pin to exhausted acctB MUST fail closed and NEVER fall back to healthy acctA.
    const strictPin = admission.previewRoute({
      actor: admin,
      hostingMode: 'self_hosted',
      provider: 'openai',
      poolId: pool.poolId,
      pinnedAccountId: acctB.accountId,
      now: new Date(t0.getTime() + 60_000)
    });
    expect(strictPin.admitted).toBe(false);
    expect(strictPin.selectedAccountId).toBeNull();
    expect(strictPin.denialCode).toBe('QUOTA_EXHAUSTED');

    // 4. After TTL expires (stale observation), acctB reports quotaFreshness: 'stale' and does NOT fabricate exhaustion.
    const afterStale = admission.previewRoute({
      actor: admin,
      hostingMode: 'self_hosted',
      provider: 'openai',
      poolId: pool.poolId,
      now: new Date(t0.getTime() + 10 * 60_000)
    });
    expect(afterStale.admitted).toBe(true);
    expect(afterStale.selectedAccountId).toBe(acctB.accountId);
    expect(afterStale.candidates.find((c) => c.accountId === acctB.accountId)?.quotaFreshness).toBe('stale');

    // 5. Weekly quota observation with remaining > 0 is fresh and eligible; budgetRemainingMicros <= 0 blocks all.
    store.recordQuotaObservation(admin, {
      accountId: acctB.accountId,
      scope: 'account',
      modelId: null,
      windowType: 'weekly',
      used: 10,
      limit: 1000,
      remaining: 990,
      resetAt: new Date(t0.getTime() + 7 * 86_400_000).toISOString(),
      ttlSeconds: 600,
      confidence: 'observed',
      source: 'provider_api'
    }, new Date(t0.getTime() + 10 * 60_000));

    const budgetExhausted = admission.previewRoute({
      actor: admin,
      hostingMode: 'self_hosted',
      provider: 'openai',
      poolId: pool.poolId,
      budgetRemainingMicros: 0,
      now: new Date(t0.getTime() + 11 * 60_000)
    });
    expect(budgetExhausted.admitted).toBe(false);
    expect(budgetExhausted.denialCode).toBe('BUDGET_EXHAUSTED');
  });

  it('prevents personal subscription pooling/rotation, blocks subscription in hosted_production, and blocks silent paid/cross-provider fallback', () => {
    const { store, admission } = createFixture();
    const user: AccountActorContext = { principalId: 'user-solo' };

    const subAcct = store.createAccount(user, {
      label: 'Personal Sub',
      provider: 'anthropic',
      ownership: 'personal',
      authMethod: 'cli_device_login',
      billingClass: 'subscription',
      credentialRef: 'rcred_personal_sub'
    });
    const paidAnthropic = store.createAccount(user, {
      label: 'Paid Anthropic API',
      provider: 'anthropic',
      ownership: 'personal',
      authMethod: 'api_key',
      billingClass: 'api_billed',
      credentialRef: 'rcred_paid_ant'
    });
    const paidGoogle = store.createAccount(user, {
      label: 'Paid Google API',
      provider: 'google',
      ownership: 'personal',
      authMethod: 'api_key',
      billingClass: 'api_billed',
      credentialRef: 'rcred_paid_google'
    });

    // Pooling a personal subscription account MUST be refused.
    expect(() =>
      store.createPool(user, {
        label: 'Illegal Sub Pool',
        ownership: 'personal',
        organizationId: null,
        allowedAccountIds: [subAcct.accountId, paidAnthropic.accountId],
        preferredAccountIds: [],
        pinnedAccountId: null,
        billingPolicy: { allowPaidFallback: false, allowCrossProviderFallback: false, allowSubscriptionRotation: false },
        compatibility: { providers: ['anthropic'], dataResidency: 'any' }
      })
    ).toThrowError(HarnessError);

    // Direct subscription account: blocked in hosted_production, blocked in self_hosted without explicit opt-in, allowed with opt-in.
    expect(admission.previewRoute({
      actor: user,
      hostingMode: 'hosted_production',
      allowSelfHostedSubscription: true,
      provider: 'anthropic',
      accountId: subAcct.accountId
    }).admitted).toBe(false);

    expect(admission.previewRoute({
      actor: user,
      hostingMode: 'self_hosted',
      allowSelfHostedSubscription: false,
      provider: 'anthropic',
      accountId: subAcct.accountId
    }).admitted).toBe(false);

    expect(admission.previewRoute({
      actor: user,
      hostingMode: 'self_hosted',
      allowSelfHostedSubscription: true,
      provider: 'anthropic',
      accountId: subAcct.accountId
    }).admitted).toBe(true);

    // Silent paid escalation blocked when caller requests subscription billingClass without allowPaidFallback.
    const silentPaid = admission.previewRoute({
      actor: user,
      hostingMode: 'self_hosted',
      provider: 'anthropic',
      accountId: paidAnthropic.accountId,
      requestedBillingClass: 'subscription',
      allowPaidFallback: false
    });
    expect(silentPaid.admitted).toBe(false);
    expect(silentPaid.denialCode).toBe('POLICY_DENIED');

    // Silent cross-provider fallback blocked by default, allowed only when pool + request explicitly opt in.
    const multiProviderPool = store.createPool(user, {
      label: 'Multi-Provider Pool',
      ownership: 'personal',
      organizationId: null,
      allowedAccountIds: [paidGoogle.accountId],
      preferredAccountIds: [],
      pinnedAccountId: null,
      billingPolicy: { allowPaidFallback: false, allowCrossProviderFallback: false, allowSubscriptionRotation: false },
      compatibility: { providers: ['anthropic', 'google'], dataResidency: 'any' }
    });
    expect(admission.previewRoute({
      actor: user,
      hostingMode: 'self_hosted',
      provider: 'anthropic',
      poolId: multiProviderPool.poolId
    }).admitted).toBe(false);

    const optInPool = store.createPool(user, {
      label: 'Opt-in Cross-Provider Pool',
      ownership: 'personal',
      organizationId: null,
      allowedAccountIds: [paidGoogle.accountId],
      preferredAccountIds: [],
      pinnedAccountId: null,
      billingPolicy: { allowPaidFallback: false, allowCrossProviderFallback: true, allowSubscriptionRotation: false },
      compatibility: { providers: ['anthropic', 'google'], dataResidency: 'any' }
    });
    const crossOk = admission.previewRoute({
      actor: user,
      hostingMode: 'self_hosted',
      provider: 'anthropic',
      poolId: optInPool.poolId
    });
    expect(crossOk.admitted).toBe(true);
    expect(crossOk.selectedProvider).toBe('google');
  });

  it('classifies all 12 failure codes and ensures request-local failures never poison account health or cooldown', () => {
    const { store, admission } = createFixture();
    const user: AccountActorContext = { principalId: 'user-1' };
    const t0 = new Date('2026-12-04T12:00:00.000Z');
    const acct = store.createAccount(user, {
      label: 'Healthy Key',
      provider: 'openai',
      ownership: 'personal',
      authMethod: 'api_key',
      billingClass: 'api_billed',
      credentialRef: 'rcred_healthy_1'
    }, t0);

    // Verify all 12 canonical codes
    expect(classifyProviderFailure({ errorCode: 'quota_exhausted' }).code).toBe('QUOTA_EXHAUSTED');
    expect(classifyProviderFailure({ httpStatus: 429, retryAfterMs: 12_000 }).code).toBe('RATE_LIMITED');
    expect(classifyProviderFailure({ httpStatus: 402 }).code).toBe('BILLING_EXHAUSTED');
    expect(classifyProviderFailure({ httpStatus: 401 }).code).toBe('AUTH_REQUIRED');
    expect(classifyProviderFailure({ errorCode: 'invalid_grant' }).code).toBe('REVOKED');
    expect(classifyProviderFailure({ httpStatus: 400, errorCode: 'context_length_exceeded' }).code).toBe('REQUEST_INVALID');
    expect(classifyProviderFailure({ httpStatus: 404, message: 'model not found' }).code).toBe('MODEL_UNAVAILABLE');
    expect(classifyProviderFailure({ httpStatus: 503 }).code).toBe('PROVIDER_UNAVAILABLE');
    expect(classifyProviderFailure({ policyDenied: true }).code).toBe('POLICY_DENIED');
    expect(classifyProviderFailure({ budgetExceeded: true }).code).toBe('BUDGET_EXHAUSTED');
    expect(classifyProviderFailure({ cancelledByCaller: true }).code).toBe('STREAM_INTERRUPTED');
    expect(classifyProviderFailure({ message: 'something mysterious' }).code).toBe('UNKNOWN');

    // Request-local errors MUST NOT poison account health
    for (const signal of [
      { httpStatus: 400, errorCode: 'invalid_request_error' },
      { httpStatus: 404, message: 'model not found' },
      { cancelledByCaller: true },
      { message: 'unexpected glitch' }
    ]) {
      const classified = admission.recordFailure(acct.accountId, signal, t0);
      expect(classified.affectsAccountHealth).toBe(false);
    }
    expect(store.getAccount(user, acct.accountId).status).toBe('active');
    expect(admission.previewRoute({ actor: user, hostingMode: 'self_hosted', provider: 'openai', accountId: acct.accountId, now: t0 }).admitted).toBe(true);

    // Rate-limit failure puts account into bounded cooldown and recovers once cooldown expires
    const rl = admission.recordFailure(acct.accountId, { httpStatus: 429, retryAfterMs: 30_000 }, t0);
    expect(rl.code).toBe('RATE_LIMITED');
    expect(rl.affectsAccountHealth).toBe(true);
    expect(store.getAccount(user, acct.accountId).status).toBe('cooldown');

    expect(admission.previewRoute({
      actor: user, hostingMode: 'self_hosted', provider: 'openai', accountId: acct.accountId,
      now: new Date(t0.getTime() + 10_000)
    }).admitted).toBe(false);

    expect(admission.previewRoute({
      actor: user, hostingMode: 'self_hosted', provider: 'openai', accountId: acct.accountId,
      now: new Date(t0.getTime() + 35_000)
    }).admitted).toBe(true);
  });

  it('prevents personal existence/metadata oracles, omitted-scope bypasses, health-state downgrades, 400 message poisoning, org-in-personal pools, and non-admin quota poisoning', () => {
    const { store, admission } = createFixture();
    const alice: AccountActorContext = { principalId: 'user-alice', organizationMemberIds: ['org_acme'] };
    const orgAdmin: AccountActorContext = { principalId: 'user-admin', organizationAdminIds: ['org_acme'] };
    const t0 = new Date('2026-12-04T12:00:00.000Z');

    const aliceSub = store.createAccount(alice, {
      label: 'Alice Sub',
      provider: 'google',
      ownership: 'personal',
      authMethod: 'cli_device_login',
      billingClass: 'subscription',
      credentialRef: 'rcred_alice_sub'
    }, t0);
    store.recordQuotaObservation(alice, {
      accountId: aliceSub.accountId,
      scope: 'account',
      modelId: null,
      windowType: '5h',
      used: 5,
      limit: 100,
      remaining: 95,
      resetAt: new Date(t0.getTime() + 3_600_000).toISOString(),
      ttlSeconds: 300,
      confidence: 'observed',
      source: 'provider_header'
    }, t0);

    // 1. Foreign personal account preview MUST match nonexistent account preview (zero oracle for provider/billingClass/freshness/reason)
    const probeExisting = admission.previewRoute({
      actor: orgAdmin, hostingMode: 'self_hosted', provider: 'openai', accountId: aliceSub.accountId, now: t0
    });
    const probeMissing = admission.previewRoute({
      actor: orgAdmin, hostingMode: 'self_hosted', provider: 'openai', accountId: 'acct_000000000000000000000000', now: t0
    });
    expect(probeExisting.admitted).toBe(false);
    expect(probeExisting.denialReason).toBe(probeMissing.denialReason);
    expect(probeExisting.candidates[0]).toEqual({
      ...probeMissing.candidates[0]!,
      accountId: aliceSub.accountId
    });

    // 2. Omitting projectId or workspaceId MUST NOT bypass allowedProjectIds / allowedWorkspaceIds
    const scopedOrg = store.createAccount(orgAdmin, {
      label: 'Scoped Org API',
      provider: 'openai',
      ownership: 'organization',
      organizationId: 'org_acme',
      allowedMemberPrincipalIds: ['user-alice'],
      allowedProjectIds: ['prj_alpha_001'],
      allowedWorkspaceIds: [WS_ALLOWED],
      authMethod: 'api_key',
      billingClass: 'api_billed',
      credentialRef: 'rcred_scoped_org'
    }, t0);

    expect(admission.previewRoute({
      actor: alice, hostingMode: 'self_hosted', provider: 'openai', accountId: scopedOrg.accountId, now: t0
    }).admitted).toBe(false);
    expect(admission.previewRoute({
      actor: alice, hostingMode: 'self_hosted', provider: 'openai', accountId: scopedOrg.accountId,
      projectId: 'prj_alpha_001', now: t0
    }).admitted).toBe(false);
    expect(admission.previewRoute({
      actor: alice, hostingMode: 'self_hosted', provider: 'openai', accountId: scopedOrg.accountId,
      projectId: 'prj_alpha_001', workspaceId: WS_ALLOWED, now: t0
    }).admitted).toBe(true);

    // 3. Personal pool MUST NOT wrap an organization account, and non-admin org member MUST NOT record org quota
    expect(() => store.createPool(alice, {
      label: 'Sneaky Personal Pool',
      ownership: 'personal',
      organizationId: null,
      allowedAccountIds: [scopedOrg.accountId],
      preferredAccountIds: [],
      pinnedAccountId: null,
      billingPolicy: { allowPaidFallback: true, allowCrossProviderFallback: true, allowSubscriptionRotation: false },
      compatibility: { providers: ['openai'], dataResidency: 'any' }
    }, t0)).toThrowError(HarnessError);

    expect(() => store.recordQuotaObservation(alice, {
      accountId: scopedOrg.accountId,
      scope: 'account',
      modelId: null,
      windowType: 'weekly',
      used: 100,
      limit: 100,
      remaining: 0,
      resetAt: new Date(t0.getTime() + 7 * 86_400_000).toISOString(),
      ttlSeconds: 3600,
      confidence: 'authoritative',
      source: 'provider_header'
    }, t0)).toThrowError(HarnessError);

    // Foreign personal account quota recording hides existence as 404 NOT_FOUND
    try {
      store.recordQuotaObservation(orgAdmin, {
        accountId: aliceSub.accountId,
        scope: 'account',
        modelId: null,
        windowType: '5h',
        used: 1,
        limit: 10,
        remaining: 9,
        resetAt: null,
        ttlSeconds: 300,
        confidence: 'observed',
        source: 'provider_header'
      }, t0);
      expect.unreachable('should have thrown');
    } catch (error) {
      expect(error).toBeInstanceOf(HarnessError);
      expect((error as HarnessError).code).toBe('NOT_FOUND');
    }

    // 4. 400 invalid_request_error mentioning "billing" or "revoked" MUST classify as REQUEST_INVALID and NOT poison health
    const bad400a = admission.recordFailure(scopedOrg.accountId, {
      httpStatus: 400, errorCode: 'invalid_request_error', message: 'field "billing_id" was revoked by schema'
    }, t0);
    expect(bad400a.code).toBe('REQUEST_INVALID');
    expect(bad400a.affectsAccountHealth).toBe(false);
    expect(store.getAccount(orgAdmin, scopedOrg.accountId).status).toBe('active');

    // 5. Monotonic health state: delayed 429/503 MUST NOT downgrade disabled / auth_required / BILLING_EXHAUSTED into cooldown
    store.updateAccountStatus(orgAdmin, scopedOrg.accountId, 'disabled', { now: t0 });
    admission.recordFailure(scopedOrg.accountId, { httpStatus: 429, retryAfterMs: 5_000 }, t0);
    expect(store.getAccount(orgAdmin, scopedOrg.accountId).status).toBe('disabled');
    expect(admission.previewRoute({
      actor: orgAdmin, hostingMode: 'self_hosted', provider: 'openai', accountId: scopedOrg.accountId,
      projectId: 'prj_alpha_001', workspaceId: WS_ALLOWED, now: new Date(t0.getTime() + 60_000)
    }).admitted).toBe(false);

    // 6. QUOTA_EXHAUSTED with timed reset reports QUOTA_EXHAUSTED (not RATE_LIMITED) before reset and recovers after reset
    store.updateAccountStatus(orgAdmin, scopedOrg.accountId, 'active', { cooldownUntil: null, now: t0 });
    admission.recordFailure(scopedOrg.accountId, { errorCode: 'quota_exhausted', retryAfterMs: 60_000 }, t0);
    const duringQuotaExhausted = admission.previewRoute({
      actor: orgAdmin, hostingMode: 'self_hosted', provider: 'openai', accountId: scopedOrg.accountId,
      projectId: 'prj_alpha_001', workspaceId: WS_ALLOWED, now: new Date(t0.getTime() + 10_000)
    });
    expect(duringQuotaExhausted.admitted).toBe(false);
    expect(duringQuotaExhausted.denialCode).toBe('QUOTA_EXHAUSTED');

    const afterQuotaReset = admission.previewRoute({
      actor: orgAdmin, hostingMode: 'self_hosted', provider: 'openai', accountId: scopedOrg.accountId,
      projectId: 'prj_alpha_001', workspaceId: WS_ALLOWED, now: new Date(t0.getTime() + 65_000)
    });
    expect(afterQuotaReset.admitted).toBe(true);
  });
});
