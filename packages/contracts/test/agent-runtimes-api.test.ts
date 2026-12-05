import { describe, expect, it } from 'vitest';
import {
  AgentCommandReceiptSchema,
  AgentRuntimesListDataSchema,
  CODING_RUNTIME_ADAPTER_API_VERSION,
  RuntimeCapabilitiesSchema,
  RuntimeDescriptorSchema,
  RuntimeIdSchema
} from '../src/index.js';

function sampleCapabilities(overrides: Record<string, unknown> = {}) {
  return {
    sessionPersisted: true,
    sessionContinuable: true,
    runResumable: false,
    attemptRecoverable: false,
    streamingEvents: true,
    structuredJsonOutput: true,
    steering: { support: 'supported' },
    followUp: { support: 'supported' },
    cancellation: { support: 'supported' },
    nativeToolExecution: false,
    permissionPresets: ['review-only', 'workspace-write', 'privileged-with-approval'],
    requiresVendorEgress: false,
    requiresNetworkNone: true,
    supportsNetworkNone: true,
    traceCoverage: 'full',
    ...overrides
  };
}

function sampleDescriptor(overrides: Record<string, unknown> = {}) {
  return {
    runtimeId: 'pi-coding',
    displayName: 'Pi Coding Agent',
    vendor: 'Cloud Harness (Pi)',
    category: 'builtin',
    adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
    defaultForWorkspace: true,
    capabilities: sampleCapabilities(),
    authMethods: [
      {
        method: 'model_gateway',
        billingClass: 'api_billed',
        support: 'supported',
        headlessEligible: true,
        hostedProductionAllowed: true
      }
    ],
    versionPolicy: {
      adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
      minCliVersion: '1.7.0',
      maxCliVersion: '1.7.0',
      desiredVersion: '1.7.0',
      resolvedVersion: '1.7.0',
      lastKnownGoodVersion: '1.7.0',
      provenanceVerified: true
    },
    health: {
      status: 'ready',
      checkedAt: '2026-12-04T12:00:00.000Z',
      installedVersion: '1.7.0',
      compatible: true,
      reason: null
    },
    ...overrides
  };
}

describe('agent-runtimes-api contracts (#416)', () => {
  it('accepts valid kebab-case runtime IDs and rejects malformed ones', () => {
    for (const valid of ['pi-coding', 'pi-durable', 'claude-code', 'codex-cli', 'antigravity-cli', 'synthetic-v4']) {
      expect(RuntimeIdSchema.parse(valid)).toBe(valid);
    }
    for (const invalid of ['', 'a', 'Pi-Coding', 'claude_code', '1bad', '../escape', 'a'.repeat(65)]) {
      expect(RuntimeIdSchema.safeParse(invalid).success).toBe(false);
    }
  });

  it('validates strict runtime descriptors, HTTPS documentationUrl, and list invariants', () => {
    const descriptor = RuntimeDescriptorSchema.parse(
      sampleDescriptor({ documentationUrl: 'https://docs.example.com/runtime' })
    );
    expect(descriptor.capabilities.sessionContinuable).toBe(true);
    expect(descriptor.capabilities.runResumable).toBe(false);

    const list = AgentRuntimesListDataSchema.parse({
      defaultRuntimeId: 'pi-coding',
      runtimes: [descriptor]
    });
    expect(list.runtimes).toHaveLength(1);

    // Reject unsafe documentationUrl schemes.
    expect(RuntimeDescriptorSchema.safeParse(sampleDescriptor({ documentationUrl: 'javascript:alert(1)' })).success).toBe(false);
    expect(RuntimeDescriptorSchema.safeParse(sampleDescriptor({ documentationUrl: 'http://example.com/docs' })).success).toBe(false);
    expect(RuntimeDescriptorSchema.safeParse(sampleDescriptor({ documentationUrl: 'file:///etc/passwd' })).success).toBe(false);

    // Reject duplicate runtime IDs; allow filtered subsets where defaultRuntimeId was filtered out.
    expect(AgentRuntimesListDataSchema.safeParse({
      defaultRuntimeId: 'pi-coding',
      runtimes: [descriptor, descriptor]
    }).success).toBe(false);
    expect(AgentRuntimesListDataSchema.safeParse({
      defaultRuntimeId: 'pi-coding',
      runtimes: [sampleDescriptor({ runtimeId: 'synthetic-cli', category: 'managed_cli', defaultForWorkspace: false, capabilities: sampleCapabilities({ nativeToolExecution: true, traceCoverage: 'partial', requiresNetworkNone: false, supportsNetworkNone: false, requiresVendorEgress: true }) })]
    }).success).toBe(true);
  });

  it('enforces cross-field capability consistency invariants', () => {
    // Contradictory nativeToolExecution + full traceCoverage
    expect(RuntimeCapabilitiesSchema.safeParse(sampleCapabilities({
      nativeToolExecution: true,
      traceCoverage: 'full'
    })).success).toBe(false);

    // Contradictory sessionContinuable / runResumable without sessionPersisted
    expect(RuntimeCapabilitiesSchema.safeParse(sampleCapabilities({
      sessionPersisted: false,
      sessionContinuable: true
    })).success).toBe(false);
    expect(RuntimeCapabilitiesSchema.safeParse(sampleCapabilities({
      sessionPersisted: false,
      sessionContinuable: false,
      runResumable: true
    })).success).toBe(false);

    // Duplicate permissionPresets
    expect(RuntimeCapabilitiesSchema.safeParse(sampleCapabilities({
      permissionPresets: ['review-only', 'review-only']
    })).success).toBe(false);

    // Contradictory network-none / vendor-egress combinations
    expect(RuntimeCapabilitiesSchema.safeParse(sampleCapabilities({
      requiresNetworkNone: true,
      supportsNetworkNone: false
    })).success).toBe(false);
    expect(RuntimeCapabilitiesSchema.safeParse(sampleCapabilities({
      requiresNetworkNone: true,
      requiresVendorEgress: true
    })).success).toBe(false);
    expect(RuntimeCapabilitiesSchema.safeParse(sampleCapabilities({
      requiresNetworkNone: false,
      requiresVendorEgress: true,
      supportsNetworkNone: true
    })).success).toBe(false);
  });

  it('rejects unknown fields on RuntimeDescriptor and unsupported adapterApiVersion', () => {
    expect(RuntimeDescriptorSchema.safeParse(sampleDescriptor({ extraField: true })).success).toBe(false);
    expect(RuntimeDescriptorSchema.safeParse(sampleDescriptor({ adapterApiVersion: 2 })).success).toBe(false);
    expect(RuntimeDescriptorSchema.safeParse(sampleDescriptor({ authMethods: [] })).success).toBe(false);
  });

  it('validates canonical AgentCommandReceipt states strictly with attemptId and actorSource', () => {
    const receipt = AgentCommandReceiptSchema.parse({
      commandId: 'cmd_0123456789abcdef01234567',
      idempotencyKey: 'idem-key-0001',
      agentId: 'agent_0123456789abcdef01234567',
      attemptId: 'att_0123456789abcdef01234567',
      generation: 1,
      kind: 'steer',
      state: 'ACKNOWLEDGED',
      actorSource: 'mcp',
      reason: null,
      createdAt: '2026-12-04T12:00:00.000Z',
      updatedAt: '2026-12-04T12:00:01.000Z'
    });
    expect(receipt.state).toBe('ACKNOWLEDGED');
    expect(receipt.actorSource).toBe('mcp');

    expect(AgentCommandReceiptSchema.safeParse({
      ...receipt,
      state: 'DELIVERED'
    }).success).toBe(false);

    expect(AgentCommandReceiptSchema.safeParse({
      ...receipt,
      unexpected: 'nope'
    }).success).toBe(false);
  });
});
