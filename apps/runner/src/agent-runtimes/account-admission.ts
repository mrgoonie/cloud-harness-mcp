import {
  HarnessError,
  ProviderFailureClassificationSchema,
  RoutePreviewResultSchema,
  type AccountDataResidency,
  type AccountHostingMode,
  type AccountProjectId,
  type AgentModelApiMode,
  type ModelProviderKind,
  type ProviderFailureClassification,
  type ProviderFailureCode,
  type QuotaFreshness,
  type QuotaObservation,
  type RouteCandidateDecision,
  type RoutePreviewResult,
  type RuntimeAccountId,
  type RuntimeAccountPoolId,
  type RuntimeBillingClass,
  type RuntimeId,
  type WorkspaceId
} from '@cloud-harness/contracts';
import {
  canActorAccessAccount,
  type AccountActorContext,
  type InternalAccountRecord,
  type RuntimeAccountStore
} from './account-store.js';

export type ProviderFailureSignal = {
  httpStatus?: number | undefined;
  errorCode?: string | undefined;
  message?: string | undefined;
  retryAfterMs?: number | undefined;
  cancelledByCaller?: boolean | undefined;
  budgetExceeded?: boolean | undefined;
  policyDenied?: boolean | undefined;
};

const MAX_COOLDOWN_MS = 86_400_000;
const DEFAULT_RATE_LIMIT_COOLDOWN_MS = 60_000;
const DEFAULT_QUOTA_COOLDOWN_MS = 15 * 60_000;
const DEFAULT_OUTAGE_COOLDOWN_MS = 30_000;

function clampCooldown(ms: number | undefined, fallback: number): number {
  if (ms === undefined || !Number.isFinite(ms) || ms < 0) return fallback;
  return Math.min(MAX_COOLDOWN_MS, Math.round(ms));
}

/**
 * Classifies an upstream or admission failure into the 12-code canonical taxonomy (#717).
 *
 * Critical invariant: request-local failures (`REQUEST_INVALID`, `MODEL_UNAVAILABLE`,
 * `STREAM_INTERRUPTED`, `UNKNOWN`) NEVER mark `affectsAccountHealth: true`, so a bad prompt,
 * unsupported model name, or caller cancellation never poisons provider/account health.
 */
export function classifyProviderFailure(signal: ProviderFailureSignal): ProviderFailureClassification {
  const code = (signal.errorCode ?? '').toLowerCase();
  const msg = (signal.message ?? '').toLowerCase();
  const status = signal.httpStatus;

  if (signal.policyDenied || code === 'policy_denied' || code === 'forbidden') {
    return ProviderFailureClassificationSchema.parse({
      code: 'POLICY_DENIED',
      scope: 'policy',
      affectsAccountHealth: false,
      retryable: false,
      suggestedCooldownMs: null
    });
  }

  if (signal.budgetExceeded || code === 'budget_exhausted' || code === 'budget_exceeded') {
    return ProviderFailureClassificationSchema.parse({
      code: 'BUDGET_EXHAUSTED',
      scope: 'policy',
      affectsAccountHealth: false,
      retryable: false,
      suggestedCooldownMs: null
    });
  }

  if (signal.cancelledByCaller || code === 'stream_interrupted' || code === 'aborted' || code === 'econnreset') {
    return ProviderFailureClassificationSchema.parse({
      code: 'STREAM_INTERRUPTED',
      scope: 'request_local',
      affectsAccountHealth: false,
      retryable: true,
      suggestedCooldownMs: null
    });
  }

  // Check explicit request-local errors BEFORE fuzzy message substring heuristics so a
  // 400/422 invalid request echoing words like "billing" or "revoked" never poisons account health.
  if (
    code === 'model_unavailable' ||
    code === 'model_not_found' ||
    (status === 404 && msg.includes('model'))
  ) {
    return ProviderFailureClassificationSchema.parse({
      code: 'MODEL_UNAVAILABLE',
      scope: 'request_local',
      affectsAccountHealth: false,
      retryable: false,
      suggestedCooldownMs: null
    });
  }

  if (
    status === 400 ||
    status === 422 ||
    code === 'request_invalid' ||
    code === 'invalid_request_error' ||
    code === 'context_length_exceeded'
  ) {
    return ProviderFailureClassificationSchema.parse({
      code: 'REQUEST_INVALID',
      scope: 'request_local',
      affectsAccountHealth: false,
      retryable: false,
      suggestedCooldownMs: null
    });
  }

  if (
    code === 'revoked' ||
    code === 'invalid_grant' ||
    ((status === 401 || status === 403 || status === undefined) && msg.includes('revoked'))
  ) {
    return ProviderFailureClassificationSchema.parse({
      code: 'REVOKED',
      scope: 'account_health',
      affectsAccountHealth: true,
      retryable: false,
      suggestedCooldownMs: null
    });
  }

  if (status === 401 || code === 'auth_required' || code === 'invalid_api_key' || code === 'unauthorized') {
    return ProviderFailureClassificationSchema.parse({
      code: 'AUTH_REQUIRED',
      scope: 'account_health',
      affectsAccountHealth: true,
      retryable: false,
      suggestedCooldownMs: null
    });
  }

  if (
    status === 402 ||
    code === 'billing_exhausted' ||
    code === 'insufficient_balance' ||
    code === 'billing_hard_limit_reached' ||
    ((status === 403 || status === 429 || status === undefined) && (msg.includes('billing') || msg.includes('credit balance')))
  ) {
    return ProviderFailureClassificationSchema.parse({
      code: 'BILLING_EXHAUSTED',
      scope: 'account_health',
      affectsAccountHealth: true,
      retryable: false,
      suggestedCooldownMs: null
    });
  }

  if (
    code === 'quota_exhausted' ||
    code === 'insufficient_quota' ||
    code === 'weekly_limit_reached' ||
    code === 'window_limit_reached' ||
    ((status === 429 || status === 403 || status === undefined) && (msg.includes('quota exceeded') || msg.includes('usage limit')))
  ) {
    return ProviderFailureClassificationSchema.parse({
      code: 'QUOTA_EXHAUSTED',
      scope: 'account_health',
      affectsAccountHealth: true,
      retryable: true,
      suggestedCooldownMs: clampCooldown(signal.retryAfterMs, DEFAULT_QUOTA_COOLDOWN_MS)
    });
  }

  if (status === 429 || code === 'rate_limited' || code === 'rate_limit_exceeded' || code === 'too_many_requests') {
    return ProviderFailureClassificationSchema.parse({
      code: 'RATE_LIMITED',
      scope: 'account_health',
      affectsAccountHealth: true,
      retryable: true,
      suggestedCooldownMs: clampCooldown(signal.retryAfterMs, DEFAULT_RATE_LIMIT_COOLDOWN_MS)
    });
  }

  if (
    (status !== undefined && status >= 500 && status <= 599) ||
    code === 'provider_unavailable' ||
    code === 'overloaded_error' ||
    code === 'service_unavailable'
  ) {
    return ProviderFailureClassificationSchema.parse({
      code: 'PROVIDER_UNAVAILABLE',
      scope: 'provider_outage',
      affectsAccountHealth: true,
      retryable: true,
      suggestedCooldownMs: clampCooldown(signal.retryAfterMs, DEFAULT_OUTAGE_COOLDOWN_MS)
    });
  }

  return ProviderFailureClassificationSchema.parse({
    code: 'UNKNOWN',
    scope: 'request_local',
    affectsAccountHealth: false,
    retryable: false,
    suggestedCooldownMs: null
  });
}

export type RouteAdmissionRequest = {
  actor: AccountActorContext;
  hostingMode: AccountHostingMode;
  allowSelfHostedSubscription?: boolean | undefined;
  provider: ModelProviderKind;
  runtimeId?: RuntimeId | undefined;
  model?: string | undefined;
  apiMode?: AgentModelApiMode | undefined;
  projectId?: AccountProjectId | undefined;
  workspaceId?: WorkspaceId | undefined;
  requiredDataResidency?: AccountDataResidency | undefined;
  /** Target billing class preferred by caller (e.g. `'subscription'` to prevent silent paid escalation). */
  requestedBillingClass?: RuntimeBillingClass | undefined;
  allowPaidFallback?: boolean | undefined;
  allowCrossProviderFallback?: boolean | undefined;
  budgetRemainingMicros?: number | undefined;
  /** Either specify `poolId` (opt-in API pool) or `accountId` (direct single account). */
  poolId?: RuntimeAccountPoolId | undefined;
  accountId?: RuntimeAccountId | undefined;
  /** Explicit caller pin; strictly authoritative over any fallback or preference order. */
  pinnedAccountId?: RuntimeAccountId | undefined;
  now?: Date | undefined;
};

export type AdmittedAccountGrant = {
  accountId: RuntimeAccountId;
  provider: ModelProviderKind;
  billingClass: RuntimeBillingClass;
  credentialRef: string;
  grantGeneration: number;
  quotaFreshness: QuotaFreshness;
  preview: RoutePreviewResult;
};

function evaluateQuotaForAccount(
  observations: readonly QuotaObservation[],
  modelId: string | undefined,
  nowMs: number
): { freshness: QuotaFreshness; exhausted: boolean; reason: string | null } {
  const relevant = observations.filter(
    (obs) => obs.scope !== 'model' || (modelId !== undefined && obs.modelId === modelId)
  );
  if (relevant.length === 0) {
    return { freshness: 'unknown', exhausted: false, reason: null };
  }

  let bestFreshness: QuotaFreshness = 'unknown';
  for (const obs of relevant) {
    if (obs.freshness === 'fresh') bestFreshness = 'fresh';
    else if (obs.freshness === 'stale' && bestFreshness === 'unknown') bestFreshness = 'stale';

    if (obs.freshness === 'fresh' && obs.remaining === 0) {
      const resetMs = obs.resetAt ? Date.parse(obs.resetAt) : Number.NaN;
      if (!obs.resetAt || Number.isNaN(resetMs) || resetMs > nowMs) {
        return {
          freshness: 'fresh',
          exhausted: true,
          reason: `quota exhausted for ${obs.windowType} window`
        };
      }
    }
  }
  return { freshness: bestFreshness, exhausted: false, reason: null };
}

function mapFailureCodeToStatus(code: ProviderFailureCode): number {
  switch (code) {
    case 'POLICY_DENIED':
    case 'REVOKED':
    case 'AUTH_REQUIRED':
      return 403;
    case 'BUDGET_EXHAUSTED':
    case 'QUOTA_EXHAUSTED':
    case 'BILLING_EXHAUSTED':
    case 'RATE_LIMITED':
      return 429;
    case 'REQUEST_INVALID':
    case 'MODEL_UNAVAILABLE':
      return 400;
    case 'PROVIDER_UNAVAILABLE':
    case 'STREAM_INTERRUPTED':
      return 503;
    default:
      return 409;
  }
}

/**
 * Policy-aware, deterministic account admission & route preview service (#717).
 *
 * Strict admission pipeline order:
 * 1. `principal_grant` (personal isolation, org membership + explicit grant, project/workspace allowlist)
 * 2. `provider_hosting_auth` (hosting mode, subscription opt-in, no subscription pooling, no silent paid/cross-provider escalation)
 * 3. `compatibility` (pool providers, runtimeId, model, apiMode, data residency)
 * 4. `budget` (explicit budgetRemainingMicros + fresh quota exhaustion check; unknown/stale never fabricates 0)
 * 5. `health_cooldown` (active status, timed quota exhaustion reset, unexpired cooldown)
 * 6. `pin` (strict pin is authoritative; fails closed if pinned account is ineligible)
 * 7. `preference` (ordered `preferredAccountIds`, then `allowedAccountIds` order)
 */
export class AccountAdmissionService {
  constructor(private readonly store: RuntimeAccountStore) {}

  /**
   * Read-only deterministic route preview. Never reads secrets, never calls providers,
   * never mutates account state, and never mints a grant.
   */
  previewRoute(request: RouteAdmissionRequest): RoutePreviewResult {
    const now = request.now ?? new Date();
    const nowMs = now.getTime();
    const residency = request.requiredDataResidency ?? 'any';

    if (request.poolId && request.accountId) {
      throw new HarnessError('INVALID_INPUT', 'specify either poolId or accountId, not both', 400, false);
    }
    if (!request.poolId && !request.accountId) {
      throw new HarnessError('INVALID_INPUT', 'either poolId or accountId is required', 400, false);
    }

    let poolId: RuntimeAccountPoolId | null = null;
    let candidateIds: RuntimeAccountId[] = [];
    let preferredOrder: RuntimeAccountId[] = [];
    let effectivePinnedId: RuntimeAccountId | null = request.pinnedAccountId ?? null;
    let allowPaidFallback = request.allowPaidFallback ?? false;
    let allowCrossProviderFallback = request.allowCrossProviderFallback ?? false;
    let poolCompatibility: {
      providers: readonly ModelProviderKind[];
      runtimeIds?: readonly RuntimeId[] | undefined;
      models?: readonly string[] | undefined;
      apiModes?: readonly AgentModelApiMode[] | undefined;
      dataResidency: AccountDataResidency;
    } | null = null;

    if (request.poolId) {
      const pool = this.store.getPool(request.actor, request.poolId);
      poolId = pool.poolId;
      candidateIds = [...pool.allowedAccountIds];
      preferredOrder = [...pool.preferredAccountIds];
      if (request.pinnedAccountId) {
        if (!pool.allowedAccountIds.includes(request.pinnedAccountId)) {
          return RoutePreviewResultSchema.parse({
            poolId,
            admitted: false,
            selectedAccountId: null,
            selectedProvider: null,
            selectedBillingClass: null,
            denialCode: 'POLICY_DENIED',
            denialReason: 'pinnedAccountId is not in the pool allowedAccountIds allowlist',
            candidates: []
          });
        }
        effectivePinnedId = request.pinnedAccountId;
      } else {
        effectivePinnedId = pool.pinnedAccountId;
      }
      allowPaidFallback = pool.billingPolicy.allowPaidFallback && (request.allowPaidFallback ?? true);
      allowCrossProviderFallback = pool.billingPolicy.allowCrossProviderFallback && (request.allowCrossProviderFallback ?? true);
      poolCompatibility = pool.compatibility;
    } else if (request.accountId) {
      candidateIds = [request.accountId];
      effectivePinnedId = request.pinnedAccountId ?? request.accountId;
      if (request.pinnedAccountId && request.pinnedAccountId !== request.accountId) {
        return RoutePreviewResultSchema.parse({
          poolId: null,
          admitted: false,
          selectedAccountId: null,
          selectedProvider: null,
          selectedBillingClass: null,
          denialCode: 'POLICY_DENIED',
          denialReason: 'pinnedAccountId does not match requested accountId',
          candidates: []
        });
      }
    }

    const prefIndex = new Map<RuntimeAccountId, number>();
    preferredOrder.forEach((id, idx) => prefIndex.set(id, idx));

    const evaluated: Array<{ decision: RouteCandidateDecision; record: InternalAccountRecord | null; orderIdx: number }> = [];

    for (let orderIdx = 0; orderIdx < candidateIds.length; orderIdx += 1) {
      const candidateId = candidateIds[orderIdx]!;
      const record = this.store.getInternalAccountById(candidateId);
      const isPinned = effectivePinnedId === candidateId;
      const prefRank = prefIndex.has(candidateId) ? prefIndex.get(candidateId)! : null;

      // Redact missing accounts AND foreign personal accounts identically before touching
      // metadata or quota observations so callers cannot probe another principal's personal accounts.
      const isForeignPersonal =
        record !== null && record.ownership === 'personal' && record.ownerPrincipalId !== request.actor.principalId;
      if (!record || isForeignPersonal) {
        evaluated.push({
          record: null,
          orderIdx,
          decision: {
            accountId: candidateId,
            provider: request.provider,
            billingClass: 'api_billed',
            ownership: 'personal',
            eligible: false,
            rejectionStep: 'principal_grant',
            rejectionCode: 'POLICY_DENIED',
            rejectionReason: 'account is unavailable or not authorized',
            quotaFreshness: 'unknown',
            pinned: isPinned,
            preferenceRank: prefRank
          }
        });
        continue;
      }

      // Step 1: principal_grant (evaluated before loading quota observations; requires scope match)
      const access = canActorAccessAccount(request.actor, record, {
        projectId: request.projectId,
        workspaceId: request.workspaceId,
        requireScopeMatch: true
      });
      if (!access.allowed) {
        evaluated.push({
          record,
          orderIdx,
          decision: {
            accountId: record.accountId,
            provider: record.provider,
            billingClass: record.billingClass,
            ownership: record.ownership,
            eligible: false,
            rejectionStep: 'principal_grant',
            rejectionCode: 'POLICY_DENIED',
            rejectionReason: access.reason ?? 'principal not authorized for account',
            quotaFreshness: 'unknown',
            pinned: isPinned,
            preferenceRank: prefRank
          }
        });
        continue;
      }

      const observations = this.store.getLatestQuotaObservations(record.accountId, now);
      const quotaEval = evaluateQuotaForAccount(observations, request.model, nowMs);

      const reject = (
        step: RouteCandidateDecision['rejectionStep'],
        code: ProviderFailureCode,
        reason: string
      ) => {
        evaluated.push({
          record,
          orderIdx,
          decision: {
            accountId: record.accountId,
            provider: record.provider,
            billingClass: record.billingClass,
            ownership: record.ownership,
            eligible: false,
            rejectionStep: step,
            rejectionCode: code,
            rejectionReason: reason,
            quotaFreshness: quotaEval.freshness,
            pinned: isPinned,
            preferenceRank: prefRank
          }
        });
      };

      // Step 2: provider_hosting_auth
      if (record.billingClass === 'subscription') {
        if (poolId !== null) {
          reject('provider_hosting_auth', 'POLICY_DENIED', 'personal subscription accounts cannot be rotated in an account pool');
          continue;
        }
        if (request.hostingMode === 'hosted_production') {
          reject('provider_hosting_auth', 'POLICY_DENIED', 'subscription auth is disallowed in hosted production');
          continue;
        }
        if (!request.allowSelfHostedSubscription) {
          reject('provider_hosting_auth', 'POLICY_DENIED', 'self-hosted subscription auth requires explicit operator opt-in');
          continue;
        }
      }

      if (record.provider !== request.provider && !allowCrossProviderFallback) {
        reject('provider_hosting_auth', 'POLICY_DENIED', 'cross-provider fallback is disabled by policy');
        continue;
      }

      if (
        request.requestedBillingClass &&
        request.requestedBillingClass !== 'api_billed' &&
        record.billingClass === 'api_billed' &&
        !allowPaidFallback
      ) {
        reject('provider_hosting_auth', 'POLICY_DENIED', 'silent escalation to api_billed account is disabled by policy');
        continue;
      }

      // Step 3: compatibility (unconditionally enforce poolCompatibility.providers)
      if (request.runtimeId && record.runtimeId && record.runtimeId !== request.runtimeId) {
        reject('compatibility', 'POLICY_DENIED', `account is scoped to runtime "${record.runtimeId}"`);
        continue;
      }
      if (poolCompatibility) {
        if (!poolCompatibility.providers.includes(record.provider)) {
          reject('compatibility', 'POLICY_DENIED', `account provider "${record.provider}" is outside pool compatibility`);
          continue;
        }
        if (request.runtimeId && poolCompatibility.runtimeIds && poolCompatibility.runtimeIds.length > 0 && !poolCompatibility.runtimeIds.includes(request.runtimeId)) {
          reject('compatibility', 'POLICY_DENIED', 'requested runtime is outside pool compatibility');
          continue;
        }
        if (request.model && poolCompatibility.models && poolCompatibility.models.length > 0 && !poolCompatibility.models.includes(request.model)) {
          reject('compatibility', 'MODEL_UNAVAILABLE', 'requested model is outside pool compatibility');
          continue;
        }
        if (request.apiMode && poolCompatibility.apiModes && poolCompatibility.apiModes.length > 0 && !poolCompatibility.apiModes.includes(request.apiMode)) {
          reject('compatibility', 'POLICY_DENIED', 'requested apiMode is outside pool compatibility');
          continue;
        }
        if (poolCompatibility.dataResidency !== 'any' && record.dataResidency !== poolCompatibility.dataResidency) {
          reject('compatibility', 'POLICY_DENIED', `account residency does not satisfy pool requirement (${poolCompatibility.dataResidency})`);
          continue;
        }
      }
      if (residency !== 'any' && record.dataResidency !== residency) {
        reject('compatibility', 'POLICY_DENIED', `account residency does not satisfy requested residency (${residency})`);
        continue;
      }

      // Step 4: budget & quota
      if (request.budgetRemainingMicros !== undefined && request.budgetRemainingMicros <= 0) {
        reject('budget', 'BUDGET_EXHAUSTED', 'caller budget is exhausted');
        continue;
      }
      if (quotaEval.exhausted) {
        reject('budget', 'QUOTA_EXHAUSTED', quotaEval.reason ?? 'account quota exhausted');
        continue;
      }

      // Step 5: health_cooldown
      if (record.status === 'revoked') {
        reject('health_cooldown', 'REVOKED', 'account has been revoked');
        continue;
      }
      if (record.status === 'auth_required') {
        reject('health_cooldown', 'AUTH_REQUIRED', 'account requires re-authentication');
        continue;
      }
      if (record.status === 'disabled') {
        reject('health_cooldown', 'POLICY_DENIED', 'account is disabled');
        continue;
      }
      if (record.status === 'exhausted') {
        if (record.cooldownUntil === null) {
          reject('health_cooldown', 'QUOTA_EXHAUSTED', 'account is exhausted and requires operator intervention');
          continue;
        }
        const resetMs = Date.parse(record.cooldownUntil);
        if (Number.isNaN(resetMs) || resetMs > nowMs) {
          reject('health_cooldown', 'QUOTA_EXHAUSTED', 'account quota is exhausted until window reset');
          continue;
        }
      }
      if (record.status === 'cooldown') {
        const untilMs = record.cooldownUntil ? Date.parse(record.cooldownUntil) : Number.NaN;
        if (!record.cooldownUntil || Number.isNaN(untilMs) || untilMs > nowMs) {
          reject('health_cooldown', 'RATE_LIMITED', 'account is currently in cooldown');
          continue;
        }
      }

      evaluated.push({
        record,
        orderIdx,
        decision: {
          accountId: record.accountId,
          provider: record.provider,
          billingClass: record.billingClass,
          ownership: record.ownership,
          eligible: true,
          rejectionStep: null,
          rejectionCode: null,
          rejectionReason: null,
          quotaFreshness: quotaEval.freshness,
          pinned: isPinned,
          preferenceRank: prefRank
        }
      });
    }

    // Step 6: strict pin is authoritative (never silently fall back to another account).
    if (effectivePinnedId !== null) {
      const pinnedEntry = evaluated.find((entry) => entry.decision.accountId === effectivePinnedId);
      if (!pinnedEntry || !pinnedEntry.decision.eligible) {
        return RoutePreviewResultSchema.parse({
          poolId,
          admitted: false,
          selectedAccountId: null,
          selectedProvider: null,
          selectedBillingClass: null,
          denialCode: pinnedEntry?.decision.rejectionCode ?? 'POLICY_DENIED',
          denialReason: pinnedEntry?.decision.rejectionReason ?? 'pinned account is not eligible',
          candidates: evaluated.map((e) => e.decision)
        });
      }
      return RoutePreviewResultSchema.parse({
        poolId,
        admitted: true,
        selectedAccountId: pinnedEntry.decision.accountId,
        selectedProvider: pinnedEntry.decision.provider,
        selectedBillingClass: pinnedEntry.decision.billingClass,
        denialCode: null,
        denialReason: null,
        candidates: evaluated.map((e) => e.decision)
      });
    }

    // Step 7: preference ordering (preferredAccountIds first, then allowedAccountIds order).
    const eligible = evaluated.filter((entry) => entry.decision.eligible);
    if (eligible.length === 0) {
      const primaryFailure = evaluated[0]?.decision;
      return RoutePreviewResultSchema.parse({
        poolId,
        admitted: false,
        selectedAccountId: null,
        selectedProvider: null,
        selectedBillingClass: null,
        denialCode: primaryFailure?.rejectionCode ?? 'POLICY_DENIED',
        denialReason: primaryFailure?.rejectionReason ?? 'no eligible accounts available',
        candidates: evaluated.map((e) => e.decision)
      });
    }

    eligible.sort((a, b) => {
      const rankA = a.decision.preferenceRank ?? Number.MAX_SAFE_INTEGER;
      const rankB = b.decision.preferenceRank ?? Number.MAX_SAFE_INTEGER;
      if (rankA !== rankB) return rankA - rankB;
      return a.orderIdx - b.orderIdx;
    });

    const winner = eligible[0]!;
    return RoutePreviewResultSchema.parse({
      poolId,
      admitted: true,
      selectedAccountId: winner.decision.accountId,
      selectedProvider: winner.decision.provider,
      selectedBillingClass: winner.decision.billingClass,
      denialCode: null,
      denialReason: null,
      candidates: evaluated.map((e) => e.decision)
    });
  }

  /**
   * Executes the deterministic admission pipeline and either returns an opaque grant
   * reference or throws a `HarnessError` on denial.
   */
  admit(request: RouteAdmissionRequest): AdmittedAccountGrant {
    const preview = this.previewRoute(request);
    if (!preview.admitted || !preview.selectedAccountId) {
      const code = preview.denialCode ?? 'POLICY_DENIED';
      const harnessCode =
        code === 'BUDGET_EXHAUSTED' || code === 'QUOTA_EXHAUSTED' || code === 'RATE_LIMITED' || code === 'BILLING_EXHAUSTED'
          ? 'LIMIT_EXCEEDED'
          : code === 'PROVIDER_UNAVAILABLE' || code === 'STREAM_INTERRUPTED'
            ? 'UNAVAILABLE'
            : code === 'POLICY_DENIED' || code === 'REVOKED' || code === 'AUTH_REQUIRED'
              ? 'FORBIDDEN'
              : 'CONFLICT';
      throw new HarnessError(
        harnessCode,
        preview.denialReason ?? `account admission denied (${code})`,
        mapFailureCodeToStatus(code),
        code === 'RATE_LIMITED' || code === 'PROVIDER_UNAVAILABLE'
      );
    }

    const record = this.store.getInternalAccountById(preview.selectedAccountId);
    if (!record) {
      throw new HarnessError('NOT_FOUND', 'selected runtime account no longer exists', 404, false);
    }
    const candidate = preview.candidates.find((c) => c.accountId === record.accountId);
    return {
      accountId: record.accountId,
      provider: record.provider,
      billingClass: record.billingClass,
      credentialRef: record.credentialRef,
      grantGeneration: record.grantGeneration,
      quotaFreshness: candidate?.quotaFreshness ?? 'unknown',
      preview
    };
  }

  /**
   * Records a classified failure against an account. Request-local failures never mutate
   * account health or trigger cooldowns.
   */
  recordFailure(
    accountId: RuntimeAccountId,
    signal: ProviderFailureSignal,
    now = new Date()
  ): ProviderFailureClassification {
    const classification = classifyProviderFailure(signal);
    if (!classification.affectsAccountHealth) {
      return classification;
    }

    const cooldownUntil = classification.suggestedCooldownMs !== null
      ? new Date(now.getTime() + classification.suggestedCooldownMs).toISOString()
      : null;

    if (classification.code === 'REVOKED') {
      this.store.applyHealthState(accountId, 'revoked', null, now);
    } else if (classification.code === 'AUTH_REQUIRED') {
      this.store.applyHealthState(accountId, 'auth_required', null, now);
    } else if (classification.code === 'BILLING_EXHAUSTED') {
      this.store.applyHealthState(accountId, 'exhausted', null, now);
    } else if (classification.code === 'QUOTA_EXHAUSTED') {
      this.store.applyHealthState(accountId, 'exhausted', cooldownUntil, now);
    } else if (classification.code === 'RATE_LIMITED' || classification.code === 'PROVIDER_UNAVAILABLE') {
      this.store.applyHealthState(accountId, 'cooldown', cooldownUntil, now);
    }

    return classification;
  }
}
