import { describe, expect, it } from 'vitest';
import {
  CODING_RUNTIME_ADAPTER_API_VERSION,
  ManagedRuntimeArtifactManifestSchema,
  RuntimeCredentialCreateInputSchema,
  RuntimeCredentialMetadataSchema
} from '../src/index.js';

describe('managed-runtimes-api contracts (#397, #748)', () => {
  it('enforces pinned stable semver, matching packageSpec, sha256 provenance, and HTTPS officialDocsUrl', () => {
    const valid = ManagedRuntimeArtifactManifestSchema.parse({
      runtimeId: 'claude-code',
      adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
      version: '2.1.261',
      platform: 'linux-x64',
      installSource: 'npm_pinned',
      packageSpec: '@anthropic-ai/claude-code@2.1.261',
      sha256: 'a'.repeat(64),
      provenanceVerified: true,
      license: 'Commercial (Anthropic)',
      officialDocsUrl: 'https://code.claude.com/docs/en/overview'
    });
    expect(valid.provenanceVerified).toBe(true);

    // Reject provenanceVerified: true with null sha256.
    expect(ManagedRuntimeArtifactManifestSchema.safeParse({
      ...valid,
      sha256: null,
      provenanceVerified: true
    }).success).toBe(false);

    // Reject non-HTTPS docs URL.
    expect(ManagedRuntimeArtifactManifestSchema.safeParse({
      ...valid,
      officialDocsUrl: 'http://code.claude.com/docs/en/overview'
    }).success).toBe(false);

    // Reject pre-release version, unpinned @latest, URL packageSpec, or version mismatch.
    expect(ManagedRuntimeArtifactManifestSchema.safeParse({ ...valid, version: '2.1.261-beta.1' }).success).toBe(false);
    expect(ManagedRuntimeArtifactManifestSchema.safeParse({ ...valid, packageSpec: '@anthropic-ai/claude-code@latest' }).success).toBe(false);
    expect(ManagedRuntimeArtifactManifestSchema.safeParse({ ...valid, packageSpec: 'https://evil.test/install.sh' }).success).toBe(false);
    expect(ManagedRuntimeArtifactManifestSchema.safeParse({ ...valid, packageSpec: '@anthropic-ai/claude-code@2.1.260' }).success).toBe(false);
  });

  it('rejects secretValue on write-only metadata and rejects blank/NUL secrets and empty/duplicate workspace allowlists', () => {
    const meta = RuntimeCredentialMetadataSchema.parse({
      credentialId: 'rcred_0123456789abcdef01234567',
      runtimeId: 'codex-cli',
      authMethod: 'api_key',
      billingClass: 'api_billed',
      label: 'Personal OpenAI Key',
      status: 'connected',
      activeVersion: 1,
      generation: 1,
      allowedWorkspaceIds: ['ws_0123456789abcdef01234567'],
      expiresAt: null,
      lastVerifiedAt: null,
      createdAt: '2026-12-04T12:00:00.000Z',
      updatedAt: '2026-12-04T12:00:00.000Z'
    });
    expect(meta.status).toBe('connected');

    // Strict schema rejects any accidental secretValue field on metadata read models.
    expect(RuntimeCredentialMetadataSchema.safeParse({
      ...meta,
      secretValue: 'sk-leaked'
    }).success).toBe(false);

    // Empty non-null allowlist, duplicate IDs, blank-only secrets, and NUL bytes rejected on create.
    expect(RuntimeCredentialCreateInputSchema.safeParse({
      runtimeId: 'codex-cli',
      authMethod: 'api_key',
      label: 'Key',
      secretValue: 'sk-test-value',
      allowedWorkspaceIds: []
    }).success).toBe(false);
    expect(RuntimeCredentialCreateInputSchema.safeParse({
      runtimeId: 'codex-cli',
      authMethod: 'api_key',
      label: 'Key',
      secretValue: 'sk-test-value',
      allowedWorkspaceIds: ['ws_0123456789abcdef01234567', 'ws_0123456789abcdef01234567']
    }).success).toBe(false);
    expect(RuntimeCredentialCreateInputSchema.safeParse({
      runtimeId: 'codex-cli',
      authMethod: 'api_key',
      label: 'Key',
      secretValue: '   \t\n  '
    }).success).toBe(false);
    expect(RuntimeCredentialCreateInputSchema.safeParse({
      runtimeId: 'codex-cli',
      authMethod: 'api_key',
      label: 'Key',
      secretValue: 'sk-has\0nul'
    }).success).toBe(false);
  });
});
