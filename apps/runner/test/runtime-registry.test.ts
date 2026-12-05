import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  CODING_RUNTIME_ADAPTER_API_VERSION,
  HarnessError,
  type RuntimeDescriptor
} from '@cloud-harness/contracts';
import {
  createPiCodingRuntimeAdapter,
  createPiDurableRuntimeAdapter,
  DEFAULT_CODING_RUNTIME_ID,
  PINNED_PI_CODING_VERSION,
  PINNED_PI_DURABLE_VERSION,
  RuntimeRegistry,
  type CodingRuntimeAdapter
} from '../src/agent-runtimes/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '../../..');

function createSyntheticManagedAdapter(runtimeId = 'synthetic-cli'): CodingRuntimeAdapter {
  const health = {
    status: 'ready' as const,
    checkedAt: '2026-12-04T12:00:00.000Z',
    installedVersion: '2.1.0',
    compatible: true,
    reason: null
  };
  const descriptor: RuntimeDescriptor = {
    runtimeId,
    displayName: 'Synthetic CLI',
    vendor: 'Test Vendor',
    category: 'managed_cli',
    adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
    defaultForWorkspace: false,
    capabilities: {
      sessionPersisted: true,
      sessionContinuable: true,
      runResumable: false,
      attemptRecoverable: false,
      streamingEvents: true,
      structuredJsonOutput: true,
      steering: { support: 'unsupported', reason: 'non-interactive single-turn CLI' },
      followUp: { support: 'supported' },
      cancellation: { support: 'supported' },
      nativeToolExecution: true,
      permissionPresets: ['review-only', 'workspace-write'],
      requiresVendorEgress: true,
      requiresNetworkNone: false,
      supportsNetworkNone: false,
      traceCoverage: 'partial'
    },
    authMethods: [
      {
        method: 'api_key',
        billingClass: 'api_billed',
        support: 'supported',
        headlessEligible: true,
        hostedProductionAllowed: true
      }
    ],
    versionPolicy: {
      adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
      minCliVersion: '2.0.0',
      maxCliVersion: '2.9.9',
      desiredVersion: '2.1.0',
      resolvedVersion: '2.1.0',
      lastKnownGoodVersion: '2.0.5',
      provenanceVerified: true
    },
    health
  };

  return {
    adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
    runtimeId,
    describe: () => descriptor,
    probe: () => health,
    actionManifest: () => ({
      runtimeId,
      brokered: ['files_read', 'git_status'],
      native: ['shell', 'file_write']
    }),
    checkVersionCompatibility: (installedVersion) =>
      installedVersion === '2.1.0'
        ? { compatible: true, reason: null }
        : { compatible: false, reason: `unsupported version ${String(installedVersion)}` }
  };
}

function stripTsComments(source: string): string {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:\\])\/\/[^\n]*/g, '$1');
}

describe('RuntimeRegistry and Pi facades (#416)', () => {
  it('lists Pi coding and Pi durable facades with truthful persistence, resume, and coverage capabilities', async () => {
    const fixedNow = new Date('2026-12-04T12:34:56.000Z');
    const registry = new RuntimeRegistry({
      adapters: [
        createPiCodingRuntimeAdapter(),
        createPiDurableRuntimeAdapter({ enabled: false })
      ]
    });

    expect(registry.defaultRuntimeId()).toBe(DEFAULT_CODING_RUNTIME_ID);
    const list = await registry.list({ now: fixedNow });
    expect(list.defaultRuntimeId).toBe('pi-coding');
    expect(list.runtimes.map((r) => r.runtimeId)).toEqual(['pi-coding', 'pi-durable']);

    const coding = list.runtimes[0]!;
    expect(coding.defaultForWorkspace).toBe(true);
    expect(coding.health.status).toBe('ready');
    expect(coding.health.checkedAt).toBe(fixedNow.toISOString());
    expect(coding.health.installedVersion).toBe(PINNED_PI_CODING_VERSION);
    // Default AGENT_SESSION_PERSISTENCE_ENABLED is false
    expect(coding.capabilities.sessionPersisted).toBe(false);
    expect(coding.capabilities.sessionContinuable).toBe(false);
    expect(coding.capabilities.runResumable).toBe(false);
    expect(coding.capabilities.attemptRecoverable).toBe(false);
    expect(coding.capabilities.requiresNetworkNone).toBe(true);
    expect(coding.capabilities.supportsNetworkNone).toBe(true);
    expect(coding.capabilities.requiresVendorEgress).toBe(false);
    expect(coding.capabilities.traceCoverage).toBe('full');

    const durable = list.runtimes[1]!;
    expect(durable.defaultForWorkspace).toBe(false);
    expect(durable.health.status).toBe('unavailable');
    expect(durable.health.reason).toContain('AGENT_DURABLE_RUNTIME_ENABLED');
    expect(durable.health.installedVersion).toBe(PINNED_PI_DURABLE_VERSION);
    expect(durable.capabilities.sessionPersisted).toBe(true);
    expect(durable.capabilities.runResumable).toBe(true);
    expect(durable.capabilities.attemptRecoverable).toBe(false);
    expect(durable.capabilities.requiresNetworkNone).toBe(true);

    // When sessionPersistenceEnabled is true, pi-coding reports persisted + continuable truthfully.
    const persistenceRegistry = new RuntimeRegistry({
      adapters: [createPiCodingRuntimeAdapter({ sessionPersistenceEnabled: true })]
    });
    const persistedCoding = await persistenceRegistry.describe('pi-coding');
    expect(persistedCoding.capabilities.sessionPersisted).toBe(true);
    expect(persistedCoding.capabilities.sessionContinuable).toBe(true);
    expect(persistedCoding.capabilities.runResumable).toBe(false);

    expect(registry.checkActionConformance('pi-coding', ['files_read', 'exec_run'])).toEqual({
      ok: true,
      coverage: 'full',
      operations: ['files_read', 'exec_run']
    });
  });

  it('enforces bidirectional network-none compatibility for Pi and managed CLIs', async () => {
    const registry = new RuntimeRegistry({
      adapters: [
        createPiCodingRuntimeAdapter(),
        createPiDurableRuntimeAdapter({ enabled: true }),
        createSyntheticManagedAdapter('synthetic-cli')
      ]
    });

    expect(registry.has('synthetic-cli')).toBe(true);
    const desc = await registry.describe('synthetic-cli');
    expect(desc.capabilities.traceCoverage).toBe('partial');
    expect(desc.capabilities.steering.support).toBe('unsupported');

    expect(registry.checkActionConformance('synthetic-cli', ['files_read'])).toEqual({
      ok: true,
      coverage: 'partial',
      operations: ['files_read']
    });
    expect(registry.checkActionConformance('synthetic-cli', ['exec_run'])).toEqual({
      ok: false,
      unsupported: ['exec_run']
    });

    // Pi allows network-none and REFUSES dependency-access (preserves Pi network-none invariant).
    await expect(registry.checkNetworkCompatibility('pi-coding', 'network-none')).resolves.toEqual({
      allowed: true,
      reason: null
    });
    await expect(registry.checkNetworkCompatibility('pi-coding', 'dependency-access')).resolves.toEqual({
      allowed: false,
      code: 'NETWORK_PROFILE_INCOMPATIBLE',
      reason: expect.stringContaining('network-none')
    });
    await expect(registry.checkNetworkCompatibility('pi-durable', 'dependency-access')).resolves.toEqual({
      allowed: false,
      code: 'NETWORK_PROFILE_INCOMPATIBLE',
      reason: expect.stringContaining('network-none')
    });

    // Managed CLI requiring vendor egress refuses network-none and allows dependency-access.
    await expect(registry.checkNetworkCompatibility('synthetic-cli', 'network-none')).resolves.toEqual({
      allowed: false,
      code: 'NETWORK_PROFILE_INCOMPATIBLE',
      reason: expect.stringContaining('network-none')
    });
    await expect(registry.checkNetworkCompatibility('synthetic-cli', 'dependency-access')).resolves.toEqual({
      allowed: true,
      reason: null
    });
  });

  it('fails closed on invalid/unknown IDs (without echoing secrets), mismatches, missing default, and invalid coverage', async () => {
    const registry = new RuntimeRegistry({ adapters: [createPiCodingRuntimeAdapter()] });

    expect(() => registry.register(createPiCodingRuntimeAdapter())).toThrowError(HarnessError);
    expect(() => registry.require('unknown-cli')).toThrowError(HarnessError);

    // Untrusted invalid runtimeId must NOT be echoed back in the error message.
    const secretLike = 'INVALID_SECRET_TOKEN_XYZ_999';
    try {
      registry.require(secretLike);
      expect.unreachable('should have thrown');
    } catch (error) {
      expect(error).toBeInstanceOf(HarnessError);
      expect((error as Error).message).not.toContain(secretLike);
    }

    const badVersion = {
      ...createSyntheticManagedAdapter('future-cli'),
      adapterApiVersion: 99 as unknown as typeof CODING_RUNTIME_ADAPTER_API_VERSION
    };
    expect(() => registry.register(badVersion)).toThrowError(HarnessError);

    const mismatchedDescriptor: CodingRuntimeAdapter = {
      ...createSyntheticManagedAdapter('alias-cli'),
      describe: () => createSyntheticManagedAdapter('other-cli').describe()
    };
    registry.register(mismatchedDescriptor);
    await expect(registry.describe('alias-cli')).rejects.toThrowError(HarnessError);

    const mismatchedManifest: CodingRuntimeAdapter = {
      ...createSyntheticManagedAdapter('bad-manifest-cli'),
      actionManifest: () => ({ runtimeId: 'wrong-id', brokered: ['files_read'], native: ['shell'] })
    };
    registry.register(mismatchedManifest);
    await expect(registry.describe('bad-manifest-cli')).rejects.toThrowError(HarnessError);
    expect(() => registry.checkActionConformance('bad-manifest-cli', ['files_read'])).toThrowError(HarnessError);

    // Registry with unregistered defaultRuntimeId fails closed on list().
    const missingDefaultRegistry = new RuntimeRegistry({
      defaultRuntimeId: 'missing-default',
      adapters: [createPiCodingRuntimeAdapter()]
    });
    await expect(missingDefaultRegistry.list()).rejects.toThrowError(HarnessError);

    // Registry reconciles defaultForWorkspace against its own defaultRuntimeId.
    const customDefaultRegistry = new RuntimeRegistry({
      defaultRuntimeId: 'pi-durable',
      adapters: [createPiCodingRuntimeAdapter(), createPiDurableRuntimeAdapter({ enabled: true })]
    });
    const customList = await customDefaultRegistry.list();
    expect(customList.runtimes.find((r) => r.runtimeId === 'pi-coding')?.defaultForWorkspace).toBe(false);
    expect(customList.runtimes.find((r) => r.runtimeId === 'pi-durable')?.defaultForWorkspace).toBe(true);
  });

  it('checks pinned version compatibility for Pi facades', () => {
    const coding = createPiCodingRuntimeAdapter();
    expect(coding.checkVersionCompatibility(PINNED_PI_CODING_VERSION)).toEqual({ compatible: true, reason: null });
    expect(coding.checkVersionCompatibility('0.84.2').compatible).toBe(false);
    expect(coding.checkVersionCompatibility(null).compatible).toBe(false);
  });

  it('CI conformance guard: shared control-plane core contains no hardcoded external CLI runtime-name literals', () => {
    const sharedCoreFiles = [
      'packages/contracts/src/agent-runtimes-api.ts',
      'packages/contracts/src/managed-runtimes-api.ts',
      'packages/contracts/src/runtime-accounts-api.ts',
      'apps/runner/src/agent-runtimes/index.ts',
      'apps/runner/src/agent-runtimes/ports.ts',
      'apps/runner/src/agent-runtimes/runtime-registry.ts',
      'apps/runner/src/agent-runtimes/command-broker.ts',
      'apps/runner/src/agent-runtimes/managed-runtime-installer.ts',
      'apps/runner/src/agent-runtimes/runtime-credential-store.ts',
      'apps/runner/src/agent-runtimes/managed-cli-runner.ts',
      'apps/runner/src/agent-runtimes/account-store.ts',
      'apps/runner/src/agent-runtimes/account-admission.ts',
      'apps/dashboard/src/features/agent-runtimes/runtime-model.ts',
      'apps/dashboard/src/features/agent-runtimes/agent-runtimes-page.tsx'
    ];
    const forbiddenLiteral = /['"`](?:claude|claude-code|codex|codex-cli|antigravity|antigravity-cli|agy)['"`]/i;

    for (const relPath of sharedCoreFiles) {
      const source = stripTsComments(readFileSync(resolve(repoRoot, relPath), 'utf8'));
      expect(source, `hardcoded external CLI runtime slug found in ${relPath}`).not.toMatch(forbiddenLiteral);
    }
  });
});
