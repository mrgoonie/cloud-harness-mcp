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
    expect(coding.capabilities.sessionPersisted).toBe(true);
    expect(coding.capabilities.sessionContinuable).toBe(true);
    expect(coding.capabilities.runResumable).toBe(false);
    expect(coding.capabilities.attemptRecoverable).toBe(false);
    expect(coding.capabilities.supportsNetworkNone).toBe(true);
    expect(coding.capabilities.requiresVendorEgress).toBe(false);
    expect(coding.capabilities.traceCoverage).toBe('full');

    const durable = list.runtimes[1]!;
    expect(durable.defaultForWorkspace).toBe(false);
    expect(durable.health.status).toBe('unavailable');
    expect(durable.health.reason).toContain('AGENT_DURABLE_RUNTIME_ENABLED');
    expect(durable.health.installedVersion).toBe(PINNED_PI_DURABLE_VERSION);
    expect(durable.capabilities.runResumable).toBe(true);
    expect(durable.capabilities.attemptRecoverable).toBe(false);

    expect(registry.checkActionConformance('pi-coding', ['files_read', 'exec_run'])).toEqual({
      ok: true,
      coverage: 'full',
      operations: ['files_read', 'exec_run']
    });
  });

  it('supports registering a synthetic managed CLI adapter with partial coverage and fail-closed network-none checks', async () => {
    const registry = new RuntimeRegistry({
      adapters: [
        createPiCodingRuntimeAdapter(),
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

    // Pi allows network-none; managed CLI requiring vendor egress fails closed on network-none.
    await expect(registry.checkNetworkCompatibility('pi-coding', 'network-none')).resolves.toEqual({
      allowed: true,
      reason: null
    });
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

  it('fails closed on duplicate IDs, incompatible adapter API versions, mismatched descriptor IDs, and unknown runtimes', async () => {
    const registry = new RuntimeRegistry({ adapters: [createPiCodingRuntimeAdapter()] });

    expect(() => registry.register(createPiCodingRuntimeAdapter())).toThrowError(HarnessError);
    expect(() => registry.require('unknown-cli')).toThrowError(HarnessError);
    expect(() => registry.require('INVALID_ID')).toThrowError(HarnessError);

    const badVersion = {
      ...createSyntheticManagedAdapter('future-cli'),
      adapterApiVersion: 99 as unknown as typeof CODING_RUNTIME_ADAPTER_API_VERSION
    };
    expect(() => registry.register(badVersion)).toThrowError(HarnessError);

    const mismatched: CodingRuntimeAdapter = {
      ...createSyntheticManagedAdapter('alias-cli'),
      describe: () => createSyntheticManagedAdapter('other-cli').describe()
    };
    registry.register(mismatched);
    await expect(registry.describe('alias-cli')).rejects.toThrowError(HarnessError);
  });

  it('checks pinned version compatibility for Pi facades', () => {
    const coding = createPiCodingRuntimeAdapter();
    expect(coding.checkVersionCompatibility(PINNED_PI_CODING_VERSION)).toEqual({ compatible: true, reason: null });
    expect(coding.checkVersionCompatibility('0.84.2').compatible).toBe(false);
    expect(coding.checkVersionCompatibility(null).compatible).toBe(false);
  });

  it('CI conformance guard: shared control-plane core contains no hardcoded external CLI runtime-name branches', () => {
    const sharedCoreFiles = [
      'packages/contracts/src/agent-runtimes-api.ts',
      'apps/runner/src/agent-runtimes/ports.ts',
      'apps/runner/src/agent-runtimes/runtime-registry.ts'
    ];
    const forbiddenPattern = /(?:===|!==|case\s+)\s*['"`](?:claude|claude-code|codex|codex-cli|antigravity|antigravity-cli)['"`]/i;

    for (const relPath of sharedCoreFiles) {
      const source = readFileSync(resolve(repoRoot, relPath), 'utf8');
      expect(source, `hardcoded runtime-name branch found in ${relPath}`).not.toMatch(forbiddenPattern);
    }
  });
});
