import { describe, expect, it } from 'vitest';
import {
  AccountConnectionInputSchema,
  AccountConnectionPublicSchema,
  AccountPoolInputSchema,
  AgentModelProfileInputSchema,
  ModelProfileAccountPoolBindingSchema,
  PROVIDER_FAILURE_CODES,
  QuotaObservationSchema
} from '../src/index.js';

describe('runtime-accounts-api contracts (#717)', () => {
  it('enforces personal vs organization ownership and bans org-owned subscription credentials', () => {
    const validPersonal = AccountConnectionInputSchema.parse({
      label: 'My Personal Subscription',
      provider: 'anthropic',
      ownership: 'personal',
      authMethod: 'cli_device_login',
      billingClass: 'subscription',
      credentialRef: 'rcred_0123456789abcdef'
    });
    expect(validPersonal.ownership).toBe('personal');

    // Personal account must not declare organizationId or shared members
    expect(() =>
      AccountConnectionInputSchema.parse({
        label: 'Bad Personal',
        provider: 'openai',
        ownership: 'personal',
        organizationId: 'org_acme',
        authMethod: 'api_key',
        billingClass: 'api_billed',
        credentialRef: 'rcred_0123456789abcdef'
      })
    ).toThrow();

    expect(() =>
      AccountConnectionInputSchema.parse({
        label: 'Shared Personal',
        provider: 'openai',
        ownership: 'personal',
        allowedMemberPrincipalIds: ['user-2'],
        authMethod: 'api_key',
        billingClass: 'api_billed',
        credentialRef: 'rcred_0123456789abcdef'
      })
    ).toThrow();

    // Org account requires organizationId and forbids subscription billingClass
    expect(() =>
      AccountConnectionInputSchema.parse({
        label: 'Org Sub',
        provider: 'anthropic',
        ownership: 'organization',
        organizationId: 'org_acme',
        authMethod: 'cli_device_login',
        billingClass: 'subscription',
        credentialRef: 'rcred_0123456789abcdef'
      })
    ).toThrow();

    // Public schema rejects secret-like unknown keys (strict)
    expect(() =>
      AccountConnectionPublicSchema.parse({
        accountId: 'acct_0123456789abcdef',
        label: 'Org API',
        provider: 'openai',
        runtimeId: null,
        ownership: 'organization',
        organizationId: 'org_acme',
        allowedProjectIds: [],
        allowedWorkspaceIds: [],
        authMethod: 'api_key',
        billingClass: 'api_billed',
        dataResidency: 'us',
        status: 'active',
        grantGeneration: 1,
        credentialRef: 'rcred_0123456789abcdef',
        lastVerifiedAt: null,
        cooldownUntil: null,
        createdAt: '2026-12-04T12:00:00.000Z',
        updatedAt: '2026-12-04T12:00:00.000Z',
        apiKey: 'sk-should-never-exist'
      })
    ).toThrow();
  });

  it('enforces pool allowlist/preferred/pinned invariants and structural allowSubscriptionRotation: false', () => {
    const validPool = AccountPoolInputSchema.parse({
      label: 'Team OpenAI Pool',
      ownership: 'organization',
      organizationId: 'org_team1',
      allowedAccountIds: ['acct_111111111111', 'acct_222222222222'],
      preferredAccountIds: ['acct_222222222222'],
      pinnedAccountId: null,
      compatibility: { providers: ['openai'] }
    });
    expect(validPool.billingPolicy.allowPaidFallback).toBe(false);
    expect(validPool.billingPolicy.allowCrossProviderFallback).toBe(false);
    expect(validPool.billingPolicy.allowSubscriptionRotation).toBe(false);

    // Preferred account outside allowedAccountIds must fail
    expect(() =>
      AccountPoolInputSchema.parse({
        label: 'Bad Pref',
        ownership: 'personal',
        allowedAccountIds: ['acct_111111111111'],
        preferredAccountIds: ['acct_999999999999'],
        compatibility: { providers: ['openai'] }
      })
    ).toThrow();

    // Pinned account outside allowedAccountIds must fail
    expect(() =>
      AccountPoolInputSchema.parse({
        label: 'Bad Pin',
        ownership: 'personal',
        allowedAccountIds: ['acct_111111111111'],
        pinnedAccountId: 'acct_999999999999',
        compatibility: { providers: ['openai'] }
      })
    ).toThrow();

    // Attempting to enable allowSubscriptionRotation must fail
    expect(() =>
      AccountPoolInputSchema.parse({
        label: 'Bad Rotation',
        ownership: 'personal',
        allowedAccountIds: ['acct_111111111111'],
        billingPolicy: {
          allowPaidFallback: false,
          allowCrossProviderFallback: false,
          allowSubscriptionRotation: true
        },
        compatibility: { providers: ['openai'] }
      })
    ).toThrow();
  });

  it('exposes all 12 canonical provider failure codes, honest unknown quota, and backward-compatible model profiles', () => {
    expect(PROVIDER_FAILURE_CODES).toHaveLength(12);
    expect(new Set(PROVIDER_FAILURE_CODES)).toEqual(new Set([
      'QUOTA_EXHAUSTED',
      'RATE_LIMITED',
      'BILLING_EXHAUSTED',
      'AUTH_REQUIRED',
      'REVOKED',
      'REQUEST_INVALID',
      'MODEL_UNAVAILABLE',
      'PROVIDER_UNAVAILABLE',
      'POLICY_DENIED',
      'BUDGET_EXHAUSTED',
      'STREAM_INTERRUPTED',
      'UNKNOWN'
    ]));

    // Unknown quota freshness must report remaining: null (never fabricate 0)
    expect(() =>
      QuotaObservationSchema.parse({
        observationId: 'qobs_1234567890abcdef',
        accountId: 'acct_111111111111',
        scope: 'account',
        modelId: null,
        windowType: 'unknown',
        used: null,
        limit: null,
        remaining: 0,
        resetAt: null,
        observedAt: '2026-12-04T12:00:00.000Z',
        ttlSeconds: 300,
        freshness: 'unknown',
        confidence: 'unknown',
        source: 'unknown'
      })
    ).toThrow();

    // Legacy model profile with credentialId remains 100% valid and unmodified
    const legacyProfile = AgentModelProfileInputSchema.parse({
      profileId: 'default-openai',
      displayName: 'OpenAI Default',
      credentialId: 'cred_0123456789abcdef01234567',
      model: 'gpt-5',
      apiMode: 'responses',
      pricing: { inputMicrosPerMillionTokens: 1_000_000, outputMicrosPerMillionTokens: 4_000_000 },
      limits: { maxInputTokens: 100_000, maxOutputTokens: 16_000, maxCostMicros: 5_000_000 },
      maxProxyOperations: ['files_read']
    });
    expect(legacyProfile.profileId).toBe('default-openai');

    // Separate pool-binding schema validates cleanly
    const binding = ModelProfileAccountPoolBindingSchema.parse({
      profileId: 'default-openai',
      accountPoolId: 'pool_0123456789abcdef',
      fallbackCredentialId: 'cred_0123456789abcdef01234567'
    });
    expect(binding.accountPoolId).toBe('pool_0123456789abcdef');

    // Duplicate arrays rejected up front on input schemas
    expect(() =>
      AccountConnectionInputSchema.parse({
        label: 'Dup Projects',
        provider: 'openai',
        ownership: 'organization',
        organizationId: 'org_acme',
        allowedProjectIds: ['prj_alpha_001', 'prj_alpha_001'],
        authMethod: 'api_key',
        billingClass: 'api_billed',
        credentialRef: 'rcred_0123456789abcdef'
      })
    ).toThrow();

    expect(() =>
      AccountPoolInputSchema.parse({
        label: 'Dup Models',
        ownership: 'personal',
        allowedAccountIds: ['acct_111111111111'],
        compatibility: { providers: ['openai'], models: ['gpt-5', 'gpt-5'] }
      })
    ).toThrow();
  });
});
