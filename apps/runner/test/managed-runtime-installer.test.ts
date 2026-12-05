import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import {
  CODING_RUNTIME_ADAPTER_API_VERSION,
  HarnessError,
  ManagedRuntimeArtifactManifestSchema,
  RuntimeAuthCapabilitySchema,
  RuntimeCapabilitiesSchema,
  type ManagedRuntimeArtifactManifest
} from '@cloud-harness/contracts';
import {
  checkSemverCompatibility,
  CURATED_MANAGED_CLI_MANIFESTS,
  ManagedRuntimePackageManager,
  type ManagedRuntimeInstallExecutor
} from '../src/agent-runtimes/index.js';

const dbs: DatabaseSync[] = [];
afterEach(() => {
  for (const db of dbs.splice(0)) db.close();
});

const SHA_V1 = '1'.repeat(64);
const SHA_V2 = '2'.repeat(64);

function artifact(version: string, sha256: string | null): ManagedRuntimeArtifactManifest {
  return {
    runtimeId: 'claude-code',
    adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
    version,
    platform: 'linux-x64',
    installSource: 'npm_pinned',
    packageSpec: `@anthropic-ai/claude-code@${version}`,
    sha256,
    provenanceVerified: sha256 !== null,
    license: 'Commercial (Anthropic)',
    officialDocsUrl: 'https://code.claude.com/docs/en/overview'
  };
}

describe('ManagedRuntimePackageManager and semver compatibility gate (#397, #748)', () => {
  it('enforces strict semver bounds and fails closed on pre-release, malformed, or inverted bounds', () => {
    expect(checkSemverCompatibility('2.1.261', '2.1.0', '2.99.99')).toEqual({ compatible: true, reason: null });
    expect(checkSemverCompatibility('2.0.9', '2.1.0', '2.99.99').compatible).toBe(false);
    expect(checkSemverCompatibility('3.0.0', '2.1.0', '2.99.99').compatible).toBe(false);
    expect(checkSemverCompatibility('2.1.261-canary.1', '2.1.0', '2.99.99').compatible).toBe(false);
    expect(checkSemverCompatibility(null, '2.1.0', '2.99.99').compatible).toBe(false);
    // Malformed / inverted bounds must fail closed rather than skip checks.
    expect(checkSemverCompatibility('2.1.261', 'v2.1.0', '2.99.99').compatible).toBe(false);
    expect(checkSemverCompatibility('2.1.261', '2.1.0', '2.99.99-beta.1').compatible).toBe(false);
    expect(checkSemverCompatibility('2.1.261', '3.0.0', '2.0.0').compatible).toBe(false);
  });

  it('installs curated versions, rejects substitution/throws/duplicates, and rolls back without corrupting lastKnownGoodVersion', async () => {
    const db = new DatabaseSync(':memory:');
    dbs.push(db);
    let activeSessions = 0;
    let shouldThrow = false;
    let nextResult: { ok: true; resolvedVersion: string; observedSha256: string | null } | { ok: false; error: string } = {
      ok: true,
      resolvedVersion: '2.1.260',
      observedSha256: SHA_V1
    };
    const executor: ManagedRuntimeInstallExecutor = {
      async install() {
        if (shouldThrow) throw new Error('SECRET_NETWORK_STACK_TRACE');
        return nextResult;
      }
    };

    const manager = new ManagedRuntimePackageManager(db, executor, () => activeSessions, {
      manifests: [artifact('2.1.260', SHA_V1), artifact('2.1.261', SHA_V2)],
      bounds: { 'claude-code': { minCliVersion: '2.1.0', maxCliVersion: '2.99.99' } }
    });

    // Reject duplicate artifact registration and invalid bounds.
    expect(() => manager.registerArtifact(artifact('2.1.260', SHA_V1))).toThrowError(HarnessError);
    expect(() => manager.setVersionBounds('claude-code', { minCliVersion: 'v2.0.0', maxCliVersion: '2.9.9' })).toThrowError(HarnessError);
    expect(() => manager.setVersionBounds('claude-code', { minCliVersion: '3.0.0', maxCliVersion: '2.0.0' })).toThrowError(HarnessError);

    // Reject unapproved / arbitrary version.
    await expect(manager.installOrUpgrade({
      runtimeId: 'claude-code',
      platform: 'linux-x64',
      version: '9.9.9'
    })).rejects.toThrowError(HarnessError);

    // Install v1 cleanly.
    const installed = await manager.installOrUpgrade({
      runtimeId: 'claude-code',
      platform: 'linux-x64',
      version: '2.1.260'
    });
    expect(installed.state).toBe('installed');
    expect(installed.resolvedVersion).toBe('2.1.260');
    expect(installed.lastKnownGoodVersion).toBe('2.1.260');

    // Never hot-swap binaries while active sessions are running.
    activeSessions = 1;
    await expect(manager.installOrUpgrade({
      runtimeId: 'claude-code',
      platform: 'linux-x64',
      version: '2.1.261'
    })).rejects.toThrowError(HarnessError);
    activeSessions = 0;

    // Executor throwing transitions DB state cleanly to 'failed' with sanitized message (never wedged in 'updating').
    shouldThrow = true;
    await expect(manager.installOrUpgrade({
      runtimeId: 'claude-code',
      platform: 'linux-x64',
      version: '2.1.261'
    })).rejects.toThrowError(HarnessError);
    shouldThrow = false;
    const afterThrow = manager.getRecord('claude-code');
    expect(afterThrow?.state).toBe('failed');
    expect(afterThrow?.lastError).not.toContain('SECRET_NETWORK_STACK_TRACE');
    expect(afterThrow?.lastKnownGoodVersion).toBe('2.1.260');

    // Version substitution (resolvedVersion !== manifest.version) fails closed.
    nextResult = { ok: true, resolvedVersion: '2.1.260', observedSha256: SHA_V2 };
    await expect(manager.installOrUpgrade({
      runtimeId: 'claude-code',
      platform: 'linux-x64',
      version: '2.1.261'
    })).rejects.toThrowError(HarnessError);
    expect(manager.getRecord('claude-code')?.state).toBe('failed');

    // SHA-256 mismatch fails closed and preserves lastKnownGoodVersion.
    nextResult = { ok: true, resolvedVersion: '2.1.261', observedSha256: 'f'.repeat(64) };
    await expect(manager.installOrUpgrade({
      runtimeId: 'claude-code',
      platform: 'linux-x64',
      version: '2.1.261'
    })).rejects.toThrowError(HarnessError);
    expect(manager.getRecord('claude-code')?.lastKnownGoodVersion).toBe('2.1.260');

    // Upgrade to v2 cleanly.
    nextResult = { ok: true, resolvedVersion: '2.1.261', observedSha256: SHA_V2 };
    const upgraded = await manager.installOrUpgrade({
      runtimeId: 'claude-code',
      platform: 'linux-x64',
      version: '2.1.261'
    });
    expect(upgraded.resolvedVersion).toBe('2.1.261');
    expect(upgraded.lastKnownGoodVersion).toBe('2.1.260');

    // Roll back to v1 and verify lastKnownGoodVersion stays v1 (NOT overwritten with broken v2!).
    nextResult = { ok: true, resolvedVersion: '2.1.260', observedSha256: SHA_V1 };
    const rolledBack = await manager.rollback({ runtimeId: 'claude-code', platform: 'linux-x64' });
    expect(rolledBack.state).toBe('installed');
    expect(rolledBack.resolvedVersion).toBe('2.1.260');
    expect(rolledBack.lastKnownGoodVersion).toBe('2.1.260');
  });

  it('validates every curated manifest for Claude Code, Codex CLI, and Antigravity CLI against strict Zod schemas', () => {
    expect(CURATED_MANAGED_CLI_MANIFESTS.map((m) => m.runtimeId)).toEqual([
      'claude-code',
      'codex-cli',
      'antigravity-cli'
    ]);
    for (const def of CURATED_MANAGED_CLI_MANIFESTS) {
      const caps = RuntimeCapabilitiesSchema.parse(def.capabilities);
      expect(caps.traceCoverage).toBe('partial');
      expect(caps.supportsNetworkNone).toBe(false);
      expect(caps.requiresVendorEgress).toBe(true);
      const auth = RuntimeAuthCapabilitySchema.array().min(1).parse([...def.authMethods]);
      expect(auth.length).toBeGreaterThan(0);
      expect(def.curatedArtifacts.length).toBeGreaterThan(0);
      for (const art of def.curatedArtifacts) {
        const parsed = ManagedRuntimeArtifactManifestSchema.parse(art);
        expect(checkSemverCompatibility(parsed.version, def.versionBounds.minCliVersion, def.versionBounds.maxCliVersion).compatible).toBe(true);
      }
    }
  });
});
