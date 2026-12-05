import { z } from 'zod';
import { AgentIdSchema, IdempotencyKeySchema } from './identifiers.js';

/**
 * Canonical runtime-agnostic control-plane contracts (#416, ADR 0011).
 *
 * Designed so shared API, runner, and Dashboard layers operate strictly on
 * capability descriptors rather than branching on runtime names.
 */
export const CODING_RUNTIME_ADAPTER_API_VERSION = 1 as const;

const instant = z.iso.datetime({ offset: true });
const semverLike = z.string().regex(/^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/, 'invalid semantic version');

/** Opaque, validated runtime identifier (e.g. `pi-coding`, `pi-durable`, `claude-code`, `codex-cli`, `antigravity-cli`). */
export const RuntimeIdSchema = z.string()
  .regex(/^[a-z][a-z0-9-]{1,63}$/, 'runtimeId must be a lowercase kebab-case slug (2-64 chars)');

export const RuntimeCategorySchema = z.enum(['builtin', 'managed_cli', 'remote_provider']);

export const RuntimeCapabilitySupportSchema = z.enum([
  'supported',
  'unsupported',
  'requires_authorization',
  'experimental',
  'unknown'
]);

export const RuntimeCapabilityEntrySchema = z.object({
  support: RuntimeCapabilitySupportSchema,
  reason: z.string().min(1).max(300).optional()
}).strict();

export const RuntimePermissionPresetSchema = z.enum([
  'review-only',
  'workspace-write',
  'privileged-with-approval'
]);

export const RuntimeTraceCoverageSchema = z.enum(['full', 'partial']);

export const RuntimeAuthMethodKindSchema = z.enum([
  'model_gateway',
  'api_key',
  'cli_device_login',
  'cli_interactive_login',
  'cloud_adc',
  'setup_token'
]);

export const RuntimeBillingClassSchema = z.enum([
  'api_billed',
  'subscription',
  'enterprise',
  'unknown'
]);

export const RuntimeAuthCapabilitySchema = z.object({
  method: RuntimeAuthMethodKindSchema,
  billingClass: RuntimeBillingClassSchema,
  support: RuntimeCapabilitySupportSchema,
  headlessEligible: z.boolean(),
  hostedProductionAllowed: z.boolean(),
  reason: z.string().min(1).max(300).optional()
}).strict();

export const RuntimeVersionPolicySchema = z.object({
  adapterApiVersion: z.literal(CODING_RUNTIME_ADAPTER_API_VERSION),
  minCliVersion: semverLike.nullable(),
  maxCliVersion: semverLike.nullable(),
  desiredVersion: semverLike.nullable(),
  resolvedVersion: semverLike.nullable(),
  lastKnownGoodVersion: semverLike.nullable(),
  provenanceVerified: z.boolean()
}).strict();

/**
 * Capability matrix for one runtime. Explicitly separates:
 * - `sessionPersisted`: conversation history can be persisted across runs
 * - `sessionContinuable`: a new run can continue prior conversation context
 * - `runResumable`: an interrupted run can resume unfinished engine work
 * - `attemptRecoverable`: a crashed attempt can recover in place without replay risk
 */
export const RuntimeCapabilitiesSchema = z.object({
  sessionPersisted: z.boolean(),
  sessionContinuable: z.boolean(),
  runResumable: z.boolean(),
  attemptRecoverable: z.boolean(),
  streamingEvents: z.boolean(),
  structuredJsonOutput: z.boolean(),
  steering: RuntimeCapabilityEntrySchema,
  followUp: RuntimeCapabilityEntrySchema,
  cancellation: RuntimeCapabilityEntrySchema,
  nativeToolExecution: z.boolean(),
  permissionPresets: z.array(RuntimePermissionPresetSchema).max(RuntimePermissionPresetSchema.options.length),
  requiresVendorEgress: z.boolean(),
  supportsNetworkNone: z.boolean(),
  traceCoverage: RuntimeTraceCoverageSchema
}).strict();

export const RuntimeHealthStatusSchema = z.enum([
  'ready',
  'degraded',
  'not_installed',
  'auth_required',
  'incompatible_version',
  'unavailable'
]);

export const RuntimeHealthProbeSchema = z.object({
  status: RuntimeHealthStatusSchema,
  checkedAt: instant,
  installedVersion: semverLike.nullable(),
  compatible: z.boolean(),
  reason: z.string().min(1).max(500).nullable()
}).strict();

export const RuntimeDescriptorSchema = z.object({
  runtimeId: RuntimeIdSchema,
  displayName: z.string().min(1).max(80),
  vendor: z.string().min(1).max(80),
  category: RuntimeCategorySchema,
  adapterApiVersion: z.literal(CODING_RUNTIME_ADAPTER_API_VERSION),
  defaultForWorkspace: z.boolean(),
  capabilities: RuntimeCapabilitiesSchema,
  authMethods: z.array(RuntimeAuthCapabilitySchema).min(1).max(16),
  versionPolicy: RuntimeVersionPolicySchema,
  health: RuntimeHealthProbeSchema,
  documentationUrl: z.url().max(300).optional()
}).strict();

export const AgentRuntimesListDataSchema = z.object({
  defaultRuntimeId: RuntimeIdSchema,
  runtimes: z.array(RuntimeDescriptorSchema).max(64)
}).strict();

/**
 * Canonical command lifecycle receipt (#416).
 * `SENT` never implies the runtime actually applied the command.
 */
export const AgentCommandKindSchema = z.enum(['steer', 'followUp', 'cancel']);

export const AgentCommandStateSchema = z.enum([
  'RESERVED',
  'SENT',
  'ACKNOWLEDGED',
  'APPLIED',
  'REJECTED',
  'UNKNOWN'
]);

export const AgentCommandIdSchema = z.string().regex(/^cmd_[a-f0-9]{24}$/u);

export const AgentCommandReceiptSchema = z.object({
  commandId: AgentCommandIdSchema,
  idempotencyKey: IdempotencyKeySchema,
  agentId: AgentIdSchema,
  generation: z.number().int().positive(),
  kind: AgentCommandKindSchema,
  state: AgentCommandStateSchema,
  reason: z.string().min(1).max(500).nullable(),
  createdAt: instant,
  updatedAt: instant
}).strict();

export type RuntimeId = z.infer<typeof RuntimeIdSchema>;
export type RuntimeCategory = z.infer<typeof RuntimeCategorySchema>;
export type RuntimeCapabilitySupport = z.infer<typeof RuntimeCapabilitySupportSchema>;
export type RuntimeCapabilityEntry = z.infer<typeof RuntimeCapabilityEntrySchema>;
export type RuntimePermissionPreset = z.infer<typeof RuntimePermissionPresetSchema>;
export type RuntimeTraceCoverage = z.infer<typeof RuntimeTraceCoverageSchema>;
export type RuntimeAuthMethodKind = z.infer<typeof RuntimeAuthMethodKindSchema>;
export type RuntimeBillingClass = z.infer<typeof RuntimeBillingClassSchema>;
export type RuntimeAuthCapability = z.infer<typeof RuntimeAuthCapabilitySchema>;
export type RuntimeVersionPolicy = z.infer<typeof RuntimeVersionPolicySchema>;
export type RuntimeCapabilities = z.infer<typeof RuntimeCapabilitiesSchema>;
export type RuntimeHealthStatus = z.infer<typeof RuntimeHealthStatusSchema>;
export type RuntimeHealthProbe = z.infer<typeof RuntimeHealthProbeSchema>;
export type RuntimeDescriptor = z.infer<typeof RuntimeDescriptorSchema>;
export type AgentRuntimesListData = z.infer<typeof AgentRuntimesListDataSchema>;
export type AgentCommandKind = z.infer<typeof AgentCommandKindSchema>;
export type AgentCommandState = z.infer<typeof AgentCommandStateSchema>;
export type AgentCommandId = z.infer<typeof AgentCommandIdSchema>;
export type AgentCommandReceipt = z.infer<typeof AgentCommandReceiptSchema>;
