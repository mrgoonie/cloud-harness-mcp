import { z } from 'zod';
import {
  RuntimeAuthMethodKindSchema,
  RuntimeBillingClassSchema,
  RuntimeIdSchema
} from './agent-runtimes-api.js';
import { WorkspaceIdSchema } from './identifiers.js';
import { AgentModelApiModeSchema, ModelProviderKindSchema } from './model-profile-schemas.js';

/**
 * Self-hosted Personal / Team runtime accounts, quota observation, canonical failure
 * classification, and policy-aware admission contracts (#717, ADR 0011).
 *
 * Security & privacy invariants:
 * - No secret material (API keys, OAuth tokens, ADC blobs, refresh tokens) ever appears
 *   in any schema here; accounts reference credentials solely by opaque `credentialRef`.
 * - Personal accounts (`ownership: 'personal'`) belong strictly to one principal; team
 *   admins cannot inspect, impersonate, or rotate another member's personal account.
 * - Organization accounts (`ownership: 'organization'`) cannot hold personal subscription
 *   credentials (`billingClass: 'subscription'`).
 * - Account pools (`AccountPoolSchema`) NEVER rotate personal subscriptions (`allowSubscriptionRotation: false`)
 *   and NEVER escalate silently to paid or cross-provider routes (`allowPaidFallback: false`,
 *   `allowCrossProviderFallback: false` by default).
 * - Missing or stale quota is represented honestly as `unknown` / `stale` with `null` counts,
 *   never fabricated as `0` or unlimited.
 */

const IsoDateTimeSchema = z.iso.datetime({ offset: true });

export const RuntimeAccountIdSchema = z
  .string()
  .regex(/^acct_[A-Za-z0-9_-]{8,64}$/u, 'invalid runtime account identifier');
export type RuntimeAccountId = z.infer<typeof RuntimeAccountIdSchema>;

export const RuntimeAccountPoolIdSchema = z
  .string()
  .regex(/^pool_[A-Za-z0-9_-]{8,64}$/u, 'invalid runtime account pool identifier');
export type RuntimeAccountPoolId = z.infer<typeof RuntimeAccountPoolIdSchema>;

export const AccountOrganizationIdSchema = z
  .string()
  .regex(/^org_[A-Za-z0-9_-]{4,64}$/u, 'invalid organization identifier');
export type AccountOrganizationId = z.infer<typeof AccountOrganizationIdSchema>;

export const AccountProjectIdSchema = z
  .string()
  .regex(/^prj_[A-Za-z0-9_-]{8,80}$/u, 'invalid project identifier');
export type AccountProjectId = z.infer<typeof AccountProjectIdSchema>;

export const AccountOwnershipSchema = z.enum(['personal', 'organization']);
export type AccountOwnership = z.infer<typeof AccountOwnershipSchema>;

export const AccountStatusSchema = z.enum([
  'active',
  'disabled',
  'revoked',
  'cooldown',
  'exhausted',
  'auth_required'
]);
export type AccountStatus = z.infer<typeof AccountStatusSchema>;

export const AccountHostingModeSchema = z.enum(['self_hosted', 'hosted_production']);
export type AccountHostingMode = z.infer<typeof AccountHostingModeSchema>;

export const AccountDataResidencySchema = z.enum(['any', 'us', 'eu']);
export type AccountDataResidency = z.infer<typeof AccountDataResidencySchema>;

export const AccountConnectionPublicSchema = z.object({
  accountId: RuntimeAccountIdSchema,
  label: z.string().trim().min(1).max(120),
  provider: ModelProviderKindSchema,
  runtimeId: RuntimeIdSchema.nullable(),
  ownership: AccountOwnershipSchema,
  organizationId: AccountOrganizationIdSchema.nullable(),
  allowedProjectIds: z.array(AccountProjectIdSchema).max(64),
  allowedWorkspaceIds: z.array(WorkspaceIdSchema).max(64),
  authMethod: RuntimeAuthMethodKindSchema,
  billingClass: RuntimeBillingClassSchema,
  dataResidency: AccountDataResidencySchema,
  status: AccountStatusSchema,
  grantGeneration: z.number().int().positive(),
  credentialRef: z.string().trim().min(1).max(128),
  lastVerifiedAt: IsoDateTimeSchema.nullable(),
  cooldownUntil: IsoDateTimeSchema.nullable(),
  createdAt: IsoDateTimeSchema,
  updatedAt: IsoDateTimeSchema
}).strict().superRefine((account, ctx) => {
  if (account.ownership === 'personal' && account.organizationId !== null) {
    ctx.addIssue({
      code: 'custom',
      path: ['organizationId'],
      message: 'personal accounts must have organizationId: null'
    });
  }
  if (account.ownership === 'organization') {
    if (account.organizationId === null) {
      ctx.addIssue({
        code: 'custom',
        path: ['organizationId'],
        message: 'organization accounts must declare an organizationId'
      });
    }
    if (account.billingClass === 'subscription') {
      ctx.addIssue({
        code: 'custom',
        path: ['billingClass'],
        message: 'organization accounts cannot use personal subscription credentials'
      });
    }
  }
  if (new Set(account.allowedProjectIds).size !== account.allowedProjectIds.length) {
    ctx.addIssue({
      code: 'custom',
      path: ['allowedProjectIds'],
      message: 'allowedProjectIds must not contain duplicates'
    });
  }
  if (new Set(account.allowedWorkspaceIds).size !== account.allowedWorkspaceIds.length) {
    ctx.addIssue({
      code: 'custom',
      path: ['allowedWorkspaceIds'],
      message: 'allowedWorkspaceIds must not contain duplicates'
    });
  }
});
export type AccountConnectionPublic = z.infer<typeof AccountConnectionPublicSchema>;

export const AccountConnectionInputSchema = z.object({
  label: z.string().trim().min(1).max(120),
  provider: ModelProviderKindSchema,
  runtimeId: RuntimeIdSchema.nullable().optional(),
  ownership: AccountOwnershipSchema,
  organizationId: AccountOrganizationIdSchema.nullable().optional(),
  allowedMemberPrincipalIds: z.array(z.string().trim().min(1).max(128)).max(128).optional(),
  allowedProjectIds: z.array(AccountProjectIdSchema).max(64).optional(),
  allowedWorkspaceIds: z.array(WorkspaceIdSchema).max(64).optional(),
  authMethod: RuntimeAuthMethodKindSchema,
  billingClass: RuntimeBillingClassSchema,
  dataResidency: AccountDataResidencySchema.optional(),
  credentialRef: z.string().trim().min(1).max(128)
}).strict().superRefine((input, ctx) => {
  const orgId = input.organizationId ?? null;
  if (input.ownership === 'personal' && orgId !== null) {
    ctx.addIssue({
      code: 'custom',
      path: ['organizationId'],
      message: 'personal accounts must not specify organizationId'
    });
  }
  if (input.ownership === 'personal' && (input.allowedMemberPrincipalIds?.length ?? 0) > 0) {
    ctx.addIssue({
      code: 'custom',
      path: ['allowedMemberPrincipalIds'],
      message: 'personal accounts cannot be shared with other principals'
    });
  }
  if (input.ownership === 'organization') {
    if (orgId === null) {
      ctx.addIssue({
        code: 'custom',
        path: ['organizationId'],
        message: 'organization accounts must specify organizationId'
      });
    }
    if (input.billingClass === 'subscription') {
      ctx.addIssue({
        code: 'custom',
        path: ['billingClass'],
        message: 'organization accounts cannot use personal subscription credentials'
      });
    }
  }
  if (input.allowedMemberPrincipalIds && new Set(input.allowedMemberPrincipalIds).size !== input.allowedMemberPrincipalIds.length) {
    ctx.addIssue({
      code: 'custom',
      path: ['allowedMemberPrincipalIds'],
      message: 'allowedMemberPrincipalIds must not contain duplicates'
    });
  }
  if (input.allowedProjectIds && new Set(input.allowedProjectIds).size !== input.allowedProjectIds.length) {
    ctx.addIssue({
      code: 'custom',
      path: ['allowedProjectIds'],
      message: 'allowedProjectIds must not contain duplicates'
    });
  }
  if (input.allowedWorkspaceIds && new Set(input.allowedWorkspaceIds).size !== input.allowedWorkspaceIds.length) {
    ctx.addIssue({
      code: 'custom',
      path: ['allowedWorkspaceIds'],
      message: 'allowedWorkspaceIds must not contain duplicates'
    });
  }
});
export type AccountConnectionInput = z.infer<typeof AccountConnectionInputSchema>;

export const AccountPoolBillingPolicySchema = z.object({
  allowPaidFallback: z.boolean().default(false),
  allowCrossProviderFallback: z.boolean().default(false),
  allowSubscriptionRotation: z.literal(false).default(false)
}).strict();
export type AccountPoolBillingPolicy = z.infer<typeof AccountPoolBillingPolicySchema>;

export const AccountPoolCompatibilitySchema = z.object({
  providers: z.array(ModelProviderKindSchema).min(1).max(8),
  runtimeIds: z.array(RuntimeIdSchema).max(16).optional(),
  models: z.array(z.string().trim().min(1).max(128)).max(64).optional(),
  apiModes: z.array(AgentModelApiModeSchema).max(4).optional(),
  dataResidency: AccountDataResidencySchema.default('any')
}).strict().superRefine((compat, ctx) => {
  if (new Set(compat.providers).size !== compat.providers.length) {
    ctx.addIssue({ code: 'custom', path: ['providers'], message: 'providers must not contain duplicates' });
  }
  if (compat.runtimeIds && new Set(compat.runtimeIds).size !== compat.runtimeIds.length) {
    ctx.addIssue({ code: 'custom', path: ['runtimeIds'], message: 'runtimeIds must not contain duplicates' });
  }
  if (compat.models && new Set(compat.models).size !== compat.models.length) {
    ctx.addIssue({ code: 'custom', path: ['models'], message: 'models must not contain duplicates' });
  }
  if (compat.apiModes && new Set(compat.apiModes).size !== compat.apiModes.length) {
    ctx.addIssue({ code: 'custom', path: ['apiModes'], message: 'apiModes must not contain duplicates' });
  }
});
export type AccountPoolCompatibility = z.infer<typeof AccountPoolCompatibilitySchema>;

/**
 * Planned binding linking a model profile to an opt-in account pool (kept separate from
 * public MCP `model_profile_*` input schemas until gateway persistence and
 * `model-profile-guard.ts` pool-change escalation land together).
 */
export const ModelProfileAccountPoolBindingSchema = z.object({
  profileId: z.string().min(1).max(80).regex(/^[A-Za-z0-9._-]+$/u),
  accountPoolId: RuntimeAccountPoolIdSchema.nullable(),
  fallbackCredentialId: z.string().regex(/^cred_[A-Za-z0-9_-]{20,80}$/u).nullable().optional()
}).strict();
export type ModelProfileAccountPoolBinding = z.infer<typeof ModelProfileAccountPoolBindingSchema>;

function refineAccountPool(
  pool: {
    ownership: AccountOwnership;
    organizationId: AccountOrganizationId | null;
    allowedAccountIds: RuntimeAccountId[];
    preferredAccountIds: RuntimeAccountId[];
    pinnedAccountId: RuntimeAccountId | null;
  },
  ctx: z.RefinementCtx
): void {
  if (pool.ownership === 'personal' && pool.organizationId !== null) {
    ctx.addIssue({ code: 'custom', path: ['organizationId'], message: 'personal pools must have organizationId: null' });
  }
  if (pool.ownership === 'organization' && pool.organizationId === null) {
    ctx.addIssue({ code: 'custom', path: ['organizationId'], message: 'organization pools must declare organizationId' });
  }
  const allowedSet = new Set(pool.allowedAccountIds);
  if (allowedSet.size !== pool.allowedAccountIds.length) {
    ctx.addIssue({ code: 'custom', path: ['allowedAccountIds'], message: 'allowedAccountIds must not contain duplicates' });
  }
  if (new Set(pool.preferredAccountIds).size !== pool.preferredAccountIds.length) {
    ctx.addIssue({ code: 'custom', path: ['preferredAccountIds'], message: 'preferredAccountIds must not contain duplicates' });
  }
  for (const preferredId of pool.preferredAccountIds) {
    if (!allowedSet.has(preferredId)) {
      ctx.addIssue({
        code: 'custom',
        path: ['preferredAccountIds'],
        message: 'every preferredAccountId must be present in allowedAccountIds'
      });
      break;
    }
  }
  if (pool.pinnedAccountId !== null && !allowedSet.has(pool.pinnedAccountId)) {
    ctx.addIssue({
      code: 'custom',
      path: ['pinnedAccountId'],
      message: 'pinnedAccountId must be present in allowedAccountIds'
    });
  }
}

export const AccountPoolSchema = z.object({
  poolId: RuntimeAccountPoolIdSchema,
  label: z.string().trim().min(1).max(120),
  ownership: AccountOwnershipSchema,
  organizationId: AccountOrganizationIdSchema.nullable(),
  allowedAccountIds: z.array(RuntimeAccountIdSchema).min(1).max(32),
  preferredAccountIds: z.array(RuntimeAccountIdSchema).max(32),
  pinnedAccountId: RuntimeAccountIdSchema.nullable(),
  billingPolicy: AccountPoolBillingPolicySchema,
  compatibility: AccountPoolCompatibilitySchema,
  generation: z.number().int().positive(),
  createdAt: IsoDateTimeSchema,
  updatedAt: IsoDateTimeSchema
}).strict().superRefine(refineAccountPool);
export type AccountPool = z.infer<typeof AccountPoolSchema>;

export const AccountPoolInputSchema = z.object({
  label: z.string().trim().min(1).max(120),
  ownership: AccountOwnershipSchema,
  organizationId: AccountOrganizationIdSchema.nullable().default(null),
  allowedAccountIds: z.array(RuntimeAccountIdSchema).min(1).max(32),
  preferredAccountIds: z.array(RuntimeAccountIdSchema).max(32).default([]),
  pinnedAccountId: RuntimeAccountIdSchema.nullable().default(null),
  billingPolicy: AccountPoolBillingPolicySchema.default({
    allowPaidFallback: false,
    allowCrossProviderFallback: false,
    allowSubscriptionRotation: false
  }),
  compatibility: AccountPoolCompatibilitySchema
}).strict().superRefine(refineAccountPool);
export type AccountPoolInput = z.infer<typeof AccountPoolInputSchema>;

export const QuotaWindowTypeSchema = z.enum(['5h', 'weekly', 'daily', 'monthly', 'unknown']);
export type QuotaWindowType = z.infer<typeof QuotaWindowTypeSchema>;

export const QuotaFreshnessSchema = z.enum(['fresh', 'stale', 'unknown']);
export type QuotaFreshness = z.infer<typeof QuotaFreshnessSchema>;

export const QuotaConfidenceSchema = z.enum(['authoritative', 'observed', 'estimated', 'unknown']);
export type QuotaConfidence = z.infer<typeof QuotaConfidenceSchema>;

export const QuotaSourceSchema = z.enum(['provider_header', 'provider_api', 'local_ledger', 'unknown']);
export type QuotaSource = z.infer<typeof QuotaSourceSchema>;

export const QuotaObservationScopeSchema = z.enum(['account', 'model', 'workspace']);
export type QuotaObservationScope = z.infer<typeof QuotaObservationScopeSchema>;

export const QuotaObservationSchema = z.object({
  observationId: z.string().regex(/^qobs_[A-Za-z0-9_-]{8,64}$/u, 'invalid quota observation identifier'),
  accountId: RuntimeAccountIdSchema,
  scope: QuotaObservationScopeSchema,
  modelId: z.string().trim().min(1).max(128).nullable(),
  windowType: QuotaWindowTypeSchema,
  used: z.number().int().min(0).nullable(),
  limit: z.number().int().min(0).nullable(),
  remaining: z.number().int().min(0).nullable(),
  resetAt: IsoDateTimeSchema.nullable(),
  observedAt: IsoDateTimeSchema,
  ttlSeconds: z.number().int().min(1).max(86_400 * 7),
  freshness: QuotaFreshnessSchema,
  confidence: QuotaConfidenceSchema,
  source: QuotaSourceSchema
}).strict().superRefine((obs, ctx) => {
  if (obs.scope === 'model' && obs.modelId === null) {
    ctx.addIssue({ code: 'custom', path: ['modelId'], message: 'model-scoped quota observation requires modelId' });
  }
  if (obs.freshness === 'unknown' && obs.remaining !== null) {
    ctx.addIssue({
      code: 'custom',
      path: ['remaining'],
      message: 'unknown quota freshness must report remaining: null (never fabricate 0 or unlimited)'
    });
  }
});
export type QuotaObservation = z.infer<typeof QuotaObservationSchema>;

export const QuotaObservationInputSchema = z.object({
  accountId: RuntimeAccountIdSchema,
  scope: QuotaObservationScopeSchema.default('account'),
  modelId: z.string().trim().min(1).max(128).nullable().default(null),
  windowType: QuotaWindowTypeSchema,
  used: z.number().int().min(0).nullable().default(null),
  limit: z.number().int().min(0).nullable().default(null),
  remaining: z.number().int().min(0).nullable().default(null),
  resetAt: IsoDateTimeSchema.nullable().default(null),
  ttlSeconds: z.number().int().min(1).max(86_400 * 7).default(300),
  confidence: QuotaConfidenceSchema.default('observed'),
  source: QuotaSourceSchema.default('provider_header')
}).strict().superRefine((input, ctx) => {
  if (input.scope === 'model' && input.modelId === null) {
    ctx.addIssue({ code: 'custom', path: ['modelId'], message: 'model-scoped quota observation requires modelId' });
  }
});
export type QuotaObservationInput = z.infer<typeof QuotaObservationInputSchema>;

/**
 * Canonical 12-code provider / admission failure taxonomy (#717).
 * Separates request-local errors (which must never poison account health) from
 * account/quota/provider failures.
 */
export const PROVIDER_FAILURE_CODES = [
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
] as const;

export const ProviderFailureCodeSchema = z.enum(PROVIDER_FAILURE_CODES);
export type ProviderFailureCode = z.infer<typeof ProviderFailureCodeSchema>;

export const ProviderFailureScopeSchema = z.enum([
  'request_local',
  'account_health',
  'provider_outage',
  'policy'
]);
export type ProviderFailureScope = z.infer<typeof ProviderFailureScopeSchema>;

export const ProviderFailureClassificationSchema = z.object({
  code: ProviderFailureCodeSchema,
  scope: ProviderFailureScopeSchema,
  affectsAccountHealth: z.boolean(),
  retryable: z.boolean(),
  suggestedCooldownMs: z.number().int().min(0).max(86_400_000).nullable()
}).strict();
export type ProviderFailureClassification = z.infer<typeof ProviderFailureClassificationSchema>;

export const AdmissionStepSchema = z.enum([
  'principal_grant',
  'provider_hosting_auth',
  'compatibility',
  'budget',
  'health_cooldown',
  'pin',
  'preference'
]);
export type AdmissionStep = z.infer<typeof AdmissionStepSchema>;

export const RouteCandidateDecisionSchema = z.object({
  accountId: RuntimeAccountIdSchema,
  provider: ModelProviderKindSchema,
  billingClass: RuntimeBillingClassSchema,
  ownership: AccountOwnershipSchema,
  eligible: z.boolean(),
  rejectionStep: AdmissionStepSchema.nullable(),
  rejectionCode: ProviderFailureCodeSchema.nullable(),
  rejectionReason: z.string().max(500).nullable(),
  quotaFreshness: QuotaFreshnessSchema,
  pinned: z.boolean(),
  preferenceRank: z.number().int().nonnegative().nullable()
}).strict();
export type RouteCandidateDecision = z.infer<typeof RouteCandidateDecisionSchema>;

/**
 * Deterministic read-only route preview (#717).
 * Never returns credentials, never triggers upstream inference, and never mints grants.
 */
export const RoutePreviewResultSchema = z.object({
  poolId: RuntimeAccountPoolIdSchema.nullable(),
  admitted: z.boolean(),
  selectedAccountId: RuntimeAccountIdSchema.nullable(),
  selectedProvider: ModelProviderKindSchema.nullable(),
  selectedBillingClass: RuntimeBillingClassSchema.nullable(),
  denialCode: ProviderFailureCodeSchema.nullable(),
  denialReason: z.string().max(500).nullable(),
  candidates: z.array(RouteCandidateDecisionSchema).max(64)
}).strict();
export type RoutePreviewResult = z.infer<typeof RoutePreviewResultSchema>;
