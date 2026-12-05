import { describe, expect, it } from 'vitest';
import {
  AgentCommandReceiptSchema,
  AgentRuntimesListDataSchema,
  CODING_RUNTIME_ADAPTER_API_VERSION,
  RuntimeDescriptorSchema,
  RuntimeIdSchema
} from '../src/index.js';

function sampleDescriptor(overrides: Record<string, unknown> = {}) {
  return {
    runtimeId: 'pi-coding',
    displayName: 'Pi Coding Agent',
    vendor: 'Cloud Harness (Pi)',
    category: 'builtin',
    adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
    defaultForWorkspace: true,
    capabilities: {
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
      supportsNetworkNone: true,
      traceCoverage: 'full'
    },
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

  it('validates strict runtime descriptors and list responses', () => {
    const descriptor = RuntimeDescriptorSchema.parse(sampleDescriptor());
    expect(descriptor.capabilities.sessionContinuable).toBe(true);
    expect(descriptor.capabilities.runResumable).toBe(false);

    const list = AgentRuntimesListDataSchema.parse({
      defaultRuntimeId: 'pi-coding',
      runtimes: [descriptor]
    });
    expect(list.runtimes).toHaveLength(1);
  });

  it('rejects unknown fields on RuntimeDescriptor and unsupported adapterApiVersion', () => {
    expect(RuntimeDescriptorSchema.safeParse(sampleDescriptor({ extraField: true })).success).toBe(false);
    expect(RuntimeDescriptorSchema.safeParse(sampleDescriptor({ adapterApiVersion: 2 })).success).toBe(false);
    expect(RuntimeDescriptorSchema.safeParse(sampleDescriptor({ authMethods: [] })).success).toBe(false);
  });

  it('validates canonical AgentCommandReceipt states strictly', () => {
    const receipt = AgentCommandReceiptSchema.parse({
      commandId: 'cmd_0123456789abcdef01234567',
      idempotencyKey: 'idem-key-0001',
      agentId: 'agent_0123456789abcdef01234567',
      generation: 1,
      kind: 'steer',
      state: 'ACKNOWLEDGED',
      reason: null,
      createdAt: '2026-12-04T12:00:00.000Z',
      updatedAt: '2026-12-04T12:00:01.000Z'
    });
    expect(receipt.state).toBe('ACKNOWLEDGED');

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
