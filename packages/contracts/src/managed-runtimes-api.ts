import { z } from 'zod';
import {
  CODING_RUNTIME_ADAPTER_API_VERSION,
  RuntimeAuthMethodKindSchema,
  RuntimeBillingClassSchema,
  RuntimeIdSchema
} from './agent-runtimes-api.js';
import { WorkspaceIdSchema } from './identifiers.js';

/**
 * Contracts for managed CLI runtime installation, version pinning, safe upgrades/rollbacks,
 * and principal-scoped encrypted runtime credentials (#397, #748, ADR 0011).
 *
 * Read schemas intentionally contain NO secret value fields (write-only credentials).
 */
const instant = z.iso.datetime({ offset: true });
const stableSemver = z.string().regex(/^[0-9]+\.[0-9]+\.[0-9]+$/, 'expected stable MAJOR.MINOR.PATCH version');
const pinnedPackageSpec = z.string()
  .regex(/^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+@[0-9]+\.[0-9]+\.[0-9]+$/, 'packageSpec must be a pinned <name>@<MAJOR.MINOR.PATCH> specifier')
  .max(200);
const sha256Hex = z.string().regex(/^[a-f0-9]{64}$/u, 'expected lowercase 64-character SHA-256 hex digest');
const safeSecretValue = z.string()
  .min(1)
  .max(16_384)
  .refine((value) => value.trim().length > 0, 'secretValue must not be blank')
  .refine((value) => !value.includes('\0'), 'secretValue must not contain NUL bytes');

export const RuntimeCredentialIdSchema = z.string()
  .regex(/^rcred_[A-Za-z0-9_-]{20,80}$/, 'invalid runtime credential identifier');

export const ManagedRuntimePlatformSchema = z.enum([
  'linux-x64',
  'linux-arm64',
  'darwin-arm64',
  'darwin-x64'
]);

export const ManagedRuntimeInstallSourceSchema = z.enum([
  'npm_pinned',
  'official_release_tarball',
  'executor_image_pinned'
]);

export const ManagedRuntimeArtifactManifestSchema = z.object({
  runtimeId: RuntimeIdSchema,
  adapterApiVersion: z.literal(CODING_RUNTIME_ADAPTER_API_VERSION),
  version: stableSemver,
  platform: ManagedRuntimePlatformSchema,
  installSource: ManagedRuntimeInstallSourceSchema,
  /** Curated exact pinned package/release specifier (never an unpinned tag, shell expression, or arbitrary URL). */
  packageSpec: pinnedPackageSpec,
  /** Expected SHA-256 digest when upstream publishes checksums; null requires provenanceVerified: false. */
  sha256: sha256Hex.nullable(),
  provenanceVerified: z.boolean(),
  license: z.string().min(1).max(80),
  officialDocsUrl: z.url({ protocol: /^https$/ }).max(300)
}).strict().superRefine((value, ctx) => {
  if (value.provenanceVerified && value.sha256 === null) {
    ctx.addIssue({
      code: 'custom',
      path: ['provenanceVerified'],
      message: 'provenanceVerified cannot be true when sha256 is null'
    });
  }
  if (!value.packageSpec.endsWith(`@${value.version}`)) {
    ctx.addIssue({
      code: 'custom',
      path: ['packageSpec'],
      message: `packageSpec must pin the exact manifest version @${value.version}`
    });
  }
});

export const ManagedRuntimeInstallStateSchema = z.enum([
  'not_installed',
  'installing',
  'installed',
  'updating',
  'rollback_pending',
  'failed'
]);

export const ManagedRuntimeInstallRecordSchema = z.object({
  runtimeId: RuntimeIdSchema,
  state: ManagedRuntimeInstallStateSchema,
  desiredVersion: stableSemver.nullable(),
  resolvedVersion: stableSemver.nullable(),
  lastKnownGoodVersion: stableSemver.nullable(),
  digest: sha256Hex.nullable(),
  provenanceVerified: z.boolean(),
  installSource: ManagedRuntimeInstallSourceSchema.nullable(),
  installedAt: instant.nullable(),
  lastVerifiedAt: instant.nullable(),
  lastError: z.string().min(1).max(500).nullable(),
  updatedAt: instant
}).strict();

export const RuntimeAuthStateSchema = z.enum([
  'not_configured',
  'pending_user_action',
  'connected',
  'expired',
  'reauthorization_required',
  'revoked',
  'error',
  'unsupported'
]);

/** Write-only metadata view: intentionally has no secret value field. */
export const RuntimeCredentialMetadataSchema = z.object({
  credentialId: RuntimeCredentialIdSchema,
  runtimeId: RuntimeIdSchema,
  authMethod: RuntimeAuthMethodKindSchema,
  billingClass: RuntimeBillingClassSchema,
  label: z.string().trim().min(1).max(80),
  status: RuntimeAuthStateSchema,
  activeVersion: z.number().int().positive(),
  generation: z.number().int().positive(),
  /** Optional explicit workspace allowlist; null means scoped to principal with explicit run selection. */
  allowedWorkspaceIds: z.array(WorkspaceIdSchema).min(1).max(64).nullable(),
  expiresAt: instant.nullable(),
  lastVerifiedAt: instant.nullable(),
  createdAt: instant,
  updatedAt: instant
}).strict();

export const RuntimeCredentialCreateInputSchema = z.object({
  runtimeId: RuntimeIdSchema,
  authMethod: RuntimeAuthMethodKindSchema,
  label: z.string().trim().min(1).max(80),
  secretValue: safeSecretValue,
  allowedWorkspaceIds: z.array(WorkspaceIdSchema).min(1).max(64)
    .refine((ids) => new Set(ids).size === ids.length, 'allowedWorkspaceIds must be unique')
    .nullable()
    .optional(),
  expiresAt: instant.nullable().optional()
}).strict();

export const RuntimeCredentialRotateInputSchema = z.object({
  credentialId: RuntimeCredentialIdSchema,
  expectedGeneration: z.number().int().positive(),
  secretValue: safeSecretValue,
  expiresAt: instant.nullable().optional()
}).strict();

export const RuntimeCredentialRevokeInputSchema = z.object({
  credentialId: RuntimeCredentialIdSchema,
  expectedGeneration: z.number().int().positive()
}).strict();

export type RuntimeCredentialId = z.infer<typeof RuntimeCredentialIdSchema>;
export type ManagedRuntimePlatform = z.infer<typeof ManagedRuntimePlatformSchema>;
export type ManagedRuntimeInstallSource = z.infer<typeof ManagedRuntimeInstallSourceSchema>;
export type ManagedRuntimeArtifactManifest = z.infer<typeof ManagedRuntimeArtifactManifestSchema>;
export type ManagedRuntimeInstallState = z.infer<typeof ManagedRuntimeInstallStateSchema>;
export type ManagedRuntimeInstallRecord = z.infer<typeof ManagedRuntimeInstallRecordSchema>;
export type RuntimeAuthState = z.infer<typeof RuntimeAuthStateSchema>;
export type RuntimeCredentialMetadata = z.infer<typeof RuntimeCredentialMetadataSchema>;
export type RuntimeCredentialCreateInput = z.infer<typeof RuntimeCredentialCreateInputSchema>;
export type RuntimeCredentialRotateInput = z.infer<typeof RuntimeCredentialRotateInputSchema>;
export type RuntimeCredentialRevokeInput = z.infer<typeof RuntimeCredentialRevokeInputSchema>;
