import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { HarnessError } from '@cloud-harness/contracts';
import { AgentCommandBroker, agentCommandIdFor } from '../src/agent-runtimes/index.js';

const databases: DatabaseSync[] = [];
afterEach(() => {
  for (const db of databases.splice(0)) db.close();
});

function createBroker(): AgentCommandBroker {
  const db = new DatabaseSync(':memory:');
  databases.push(db);
  return new AgentCommandBroker(db);
}

const AGENT_ID = 'agent_0123456789abcdef01234567';
const WORKSPACE_ID = 'ws_0123456789abcdef01234567';

describe('AgentCommandBroker (#416)', () => {
  it('walks RESERVED -> SENT -> ACKNOWLEDGED -> APPLIED and replays idempotently', () => {
    const broker = createBroker();
    const first = broker.reserve({
      ownerId: 'owner-a',
      workspaceId: WORKSPACE_ID,
      agentId: AGENT_ID,
      generation: 1,
      runtimeEpoch: 3,
      idempotencyKey: 'cmd-key-0001',
      kind: 'steer',
      actorSource: 'mcp',
      payloadHash: 'sha256-payload-1',
      now: 1_700_000_000_000
    });
    expect(first.replayed).toBe(false);
    expect(first.receipt.state).toBe('RESERVED');
    expect(first.receipt.commandId).toBe(agentCommandIdFor(AGENT_ID, 1, 'cmd-key-0001'));
    expect(first.receipt.actorSource).toBe('mcp');

    const sent = broker.transition({
      ownerId: 'owner-a',
      agentId: AGENT_ID,
      generation: 1,
      runtimeEpoch: 3,
      idempotencyKey: 'cmd-key-0001',
      expectedState: 'RESERVED',
      nextState: 'SENT',
      now: 1_700_000_001_000
    });
    expect(sent.state).toBe('SENT');

    // Replaying the same key + payload returns the current state without resetting to RESERVED.
    const replay = broker.reserve({
      ownerId: 'owner-a',
      workspaceId: WORKSPACE_ID,
      agentId: AGENT_ID,
      generation: 1,
      runtimeEpoch: 3,
      idempotencyKey: 'cmd-key-0001',
      kind: 'steer',
      actorSource: 'mcp',
      payloadHash: 'sha256-payload-1',
      now: 1_700_000_002_000
    });
    expect(replay.replayed).toBe(true);
    expect(replay.receipt.state).toBe('SENT');

    const acked = broker.transition({
      ownerId: 'owner-a',
      agentId: AGENT_ID,
      generation: 1,
      runtimeEpoch: 3,
      idempotencyKey: 'cmd-key-0001',
      expectedState: 'SENT',
      nextState: 'ACKNOWLEDGED',
      now: 1_700_000_003_000
    });
    expect(acked.state).toBe('ACKNOWLEDGED');

    const applied = broker.transition({
      ownerId: 'owner-a',
      agentId: AGENT_ID,
      generation: 1,
      runtimeEpoch: 3,
      idempotencyKey: 'cmd-key-0001',
      expectedState: 'ACKNOWLEDGED',
      nextState: 'APPLIED',
      now: 1_700_000_004_000
    });
    expect(applied.state).toBe('APPLIED');

    // Terminal state cannot transition further.
    expect(() => broker.transition({
      ownerId: 'owner-a',
      agentId: AGENT_ID,
      generation: 1,
      runtimeEpoch: 3,
      idempotencyKey: 'cmd-key-0001',
      expectedState: 'APPLIED',
      nextState: 'REJECTED',
      now: 1_700_000_005_000
    })).toThrowError(HarnessError);
  });

  it('rejects payload-hash conflicts, illegal transitions, stale runtime epochs, and cross-principal access', () => {
    const broker = createBroker();
    broker.reserve({
      ownerId: 'owner-a',
      workspaceId: WORKSPACE_ID,
      agentId: AGENT_ID,
      generation: 1,
      runtimeEpoch: 5,
      idempotencyKey: 'cmd-key-0002',
      kind: 'followUp',
      actorSource: 'dashboard',
      payloadHash: 'hash-original',
      now: 1_700_000_000_000
    });

    // Different payload with same idempotencyKey fails closed with CONFLICT.
    expect(() => broker.reserve({
      ownerId: 'owner-a',
      workspaceId: WORKSPACE_ID,
      agentId: AGENT_ID,
      generation: 1,
      runtimeEpoch: 5,
      idempotencyKey: 'cmd-key-0002',
      kind: 'followUp',
      actorSource: 'dashboard',
      payloadHash: 'hash-tampered',
      now: 1_700_000_001_000
    })).toThrowError(HarnessError);

    // Illegal direct jump RESERVED -> APPLIED fails closed.
    expect(() => broker.transition({
      ownerId: 'owner-a',
      agentId: AGENT_ID,
      generation: 1,
      runtimeEpoch: 5,
      idempotencyKey: 'cmd-key-0002',
      expectedState: 'RESERVED',
      nextState: 'APPLIED',
      now: 1_700_000_001_000
    })).toThrowError(HarnessError);

    // Stale runtime epoch fails closed with CONFLICT.
    expect(() => broker.transition({
      ownerId: 'owner-a',
      agentId: AGENT_ID,
      generation: 1,
      runtimeEpoch: 4,
      idempotencyKey: 'cmd-key-0002',
      expectedState: 'RESERVED',
      nextState: 'SENT',
      now: 1_700_000_001_000
    })).toThrowError(HarnessError);

    // Cross-principal lookup returns null and transition fails with NOT_FOUND.
    expect(broker.getReceipt('owner-b', AGENT_ID, 1, 'cmd-key-0002')).toBeNull();
    expect(broker.listReceipts('owner-b', AGENT_ID, 1)).toEqual([]);
    expect(() => broker.transition({
      ownerId: 'owner-b',
      agentId: AGENT_ID,
      generation: 1,
      runtimeEpoch: 5,
      idempotencyKey: 'cmd-key-0002',
      expectedState: 'RESERVED',
      nextState: 'SENT',
      now: 1_700_000_001_000
    })).toThrowError(HarnessError);

    const receipts = broker.listReceipts('owner-a', AGENT_ID, 1);
    expect(receipts).toHaveLength(1);
    // Public receipt never leaks raw ownerId.
    expect('ownerId' in (receipts[0] as Record<string, unknown>)).toBe(false);
  });

  it('repairs stale RESERVED receipts on runner restart and purges receipts on workspace cleanup', () => {
    const broker = createBroker();
    broker.reserve({
      ownerId: 'owner-a',
      workspaceId: WORKSPACE_ID,
      agentId: AGENT_ID,
      generation: 1,
      runtimeEpoch: 2,
      idempotencyKey: 'cmd-stale-001',
      kind: 'steer',
      actorSource: 'mcp',
      payloadHash: 'hash-stale',
      now: 1_700_000_000_000
    });
    broker.reserve({
      ownerId: 'owner-a',
      workspaceId: WORKSPACE_ID,
      agentId: AGENT_ID,
      generation: 1,
      runtimeEpoch: 3,
      idempotencyKey: 'cmd-current-001',
      kind: 'followUp',
      actorSource: 'mcp',
      payloadHash: 'hash-current',
      now: 1_700_000_001_000
    });

    const repaired = broker.markStaleReservedUnknown(3, 1_700_000_002_000);
    expect(repaired).toBe(1);
    expect(broker.getReceipt('owner-a', AGENT_ID, 1, 'cmd-stale-001')?.state).toBe('UNKNOWN');
    expect(broker.getReceipt('owner-a', AGENT_ID, 1, 'cmd-current-001')?.state).toBe('RESERVED');

    // Workspace cleanup deletes only the owning principal's workspace rows.
    expect(broker.deleteForWorkspace('owner-b', WORKSPACE_ID)).toBe(0);
    expect(broker.deleteForWorkspace('owner-a', WORKSPACE_ID)).toBe(2);
    expect(broker.listReceipts('owner-a', AGENT_ID, 1)).toEqual([]);
  });
});
