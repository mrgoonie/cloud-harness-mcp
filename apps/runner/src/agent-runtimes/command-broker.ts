import { createHash } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import {
  AgentCommandIdSchema,
  AgentCommandReceiptSchema,
  AgentIdSchema,
  HarnessError,
  IdempotencyKeySchema,
  WorkspaceIdSchema,
  type AgentCommandActorSource,
  type AgentCommandId,
  type AgentCommandKind,
  type AgentCommandReceipt,
  type AgentCommandState
} from '@cloud-harness/contracts';
import { agentAttemptIdFor } from '../agent-event-store.js';

/**
 * Allowed state machine transitions for canonical agent commands (#416, ADR 0011).
 * `SENT` never implies `APPLIED`, and terminal states (`APPLIED`, `REJECTED`, `UNKNOWN`)
 * cannot transition further.
 */
const ALLOWED_TRANSITIONS: Readonly<Record<AgentCommandState, ReadonlySet<AgentCommandState>>> = {
  RESERVED: new Set<AgentCommandState>(['SENT', 'REJECTED', 'UNKNOWN']),
  SENT: new Set<AgentCommandState>(['ACKNOWLEDGED', 'APPLIED', 'REJECTED', 'UNKNOWN']),
  ACKNOWLEDGED: new Set<AgentCommandState>(['APPLIED', 'REJECTED', 'UNKNOWN']),
  APPLIED: new Set<AgentCommandState>(),
  REJECTED: new Set<AgentCommandState>(),
  UNKNOWN: new Set<AgentCommandState>()
};

export function agentCommandIdFor(agentId: string, generation: number, idempotencyKey: string): AgentCommandId {
  const hash = createHash('sha256')
    .update(`${agentId}|${generation}|${idempotencyKey}`)
    .digest('hex')
    .slice(0, 24);
  return AgentCommandIdSchema.parse(`cmd_${hash}`);
}

export function initializeCommandBrokerSchema(database: DatabaseSync): void {
  database.exec(`
    CREATE TABLE IF NOT EXISTS agent_command_receipts (
      owner_id TEXT NOT NULL,
      workspace_id TEXT NOT NULL DEFAULT '',
      agent_id TEXT NOT NULL,
      generation INTEGER NOT NULL,
      idempotency_key TEXT NOT NULL,
      command_id TEXT NOT NULL,
      attempt_id TEXT NOT NULL,
      runtime_epoch INTEGER NOT NULL,
      kind TEXT NOT NULL,
      state TEXT NOT NULL,
      actor_source TEXT NOT NULL,
      payload_hash TEXT NOT NULL,
      reason TEXT,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      PRIMARY KEY (owner_id, agent_id, generation, idempotency_key)
    );
    CREATE INDEX IF NOT EXISTS idx_agent_command_receipts_lookup
      ON agent_command_receipts (owner_id, agent_id, generation, created_at);
    CREATE INDEX IF NOT EXISTS idx_agent_command_receipts_workspace
      ON agent_command_receipts (owner_id, workspace_id);
  `);
}

type ReceiptRow = {
  owner_id: string;
  workspace_id: string;
  agent_id: string;
  generation: number;
  idempotency_key: string;
  command_id: string;
  attempt_id: string;
  runtime_epoch: number;
  kind: AgentCommandKind;
  state: AgentCommandState;
  actor_source: AgentCommandActorSource;
  payload_hash: string;
  reason: string | null;
  created_at: number;
  updated_at: number;
};

function toPublicReceipt(row: ReceiptRow): AgentCommandReceipt {
  return AgentCommandReceiptSchema.parse({
    commandId: row.command_id,
    idempotencyKey: row.idempotency_key,
    agentId: row.agent_id,
    attemptId: row.attempt_id,
    generation: row.generation,
    kind: row.kind,
    state: row.state,
    actorSource: row.actor_source,
    reason: row.reason,
    createdAt: new Date(row.created_at).toISOString(),
    updatedAt: new Date(row.updated_at).toISOString()
  });
}

export type ReserveCommandInput = {
  ownerId: string;
  workspaceId: string;
  agentId: string;
  generation: number;
  runtimeEpoch: number;
  idempotencyKey: string;
  kind: AgentCommandKind;
  actorSource: AgentCommandActorSource;
  payloadHash: string;
  now: number;
};

export type ReserveCommandResult = {
  receipt: AgentCommandReceipt;
  replayed: boolean;
};

export type TransitionCommandInput = {
  ownerId: string;
  agentId: string;
  generation: number;
  runtimeEpoch: number;
  idempotencyKey: string;
  expectedState: AgentCommandState;
  nextState: AgentCommandState;
  reason?: string | null;
  now: number;
};

/**
 * Unified, principal-scoped command broker enforcing idempotency, payload-hash conflict checks,
 * generation and runtime-epoch fencing, restart repair (`RESERVED -> UNKNOWN`), workspace cleanup,
 * and legal state transitions across all agent runtimes.
 */
export class AgentCommandBroker {
  constructor(private readonly database: DatabaseSync) {
    initializeCommandBrokerSchema(database);
  }

  reserve(input: ReserveCommandInput): ReserveCommandResult {
    const workspaceId = WorkspaceIdSchema.parse(input.workspaceId);
    const agentId = AgentIdSchema.parse(input.agentId);
    const idempotencyKey = IdempotencyKeySchema.parse(input.idempotencyKey);
    if (!Number.isInteger(input.generation) || input.generation < 1) {
      throw new HarnessError('INVALID_INPUT', 'command generation must be a positive integer', 400, false);
    }
    if (!Number.isInteger(input.runtimeEpoch) || input.runtimeEpoch < 1) {
      throw new HarnessError('INVALID_INPUT', 'runtime epoch must be a positive integer', 400, false);
    }

    const existing = this.findRow(input.ownerId, agentId, input.generation, idempotencyKey);
    if (existing) {
      if (existing.payload_hash !== input.payloadHash || existing.kind !== input.kind) {
        throw new HarnessError(
          'CONFLICT',
          'idempotencyKey was already used with a different command payload',
          409,
          false
        );
      }
      return { receipt: toPublicReceipt(existing), replayed: true };
    }

    const commandId = agentCommandIdFor(agentId, input.generation, idempotencyKey);
    const attemptId = agentAttemptIdFor(agentId, input.generation);

    this.database.prepare(`
      INSERT INTO agent_command_receipts (
        owner_id, workspace_id, agent_id, generation, idempotency_key,
        command_id, attempt_id, runtime_epoch, kind, state,
        actor_source, payload_hash, reason, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'RESERVED', ?, ?, NULL, ?, ?)
    `).run(
      input.ownerId,
      workspaceId,
      agentId,
      input.generation,
      idempotencyKey,
      commandId,
      attemptId,
      input.runtimeEpoch,
      input.kind,
      input.actorSource,
      input.payloadHash,
      input.now,
      input.now
    );

    const inserted = this.findRow(input.ownerId, agentId, input.generation, idempotencyKey);
    if (!inserted) {
      throw new HarnessError('INTERNAL_ERROR', 'failed to load reserved command receipt', 500, false);
    }
    return { receipt: toPublicReceipt(inserted), replayed: false };
  }

  transition(input: TransitionCommandInput): AgentCommandReceipt {
    const agentId = AgentIdSchema.parse(input.agentId);
    const idempotencyKey = IdempotencyKeySchema.parse(input.idempotencyKey);
    const current = this.findRow(input.ownerId, agentId, input.generation, idempotencyKey);
    if (!current) {
      throw new HarnessError('NOT_FOUND', 'command receipt was not found', 404, false);
    }
    if (current.runtime_epoch !== input.runtimeEpoch) {
      throw new HarnessError('CONFLICT', 'command transition lost its runtime epoch fence', 409, true);
    }
    if (current.state !== input.expectedState) {
      throw new HarnessError(
        'CONFLICT',
        `command receipt is in state ${current.state}, expected ${input.expectedState}`,
        409,
        false
      );
    }
    if (!ALLOWED_TRANSITIONS[current.state].has(input.nextState)) {
      throw new HarnessError(
        'CONFLICT',
        `illegal command state transition from ${current.state} to ${input.nextState}`,
        409,
        false
      );
    }

    const sanitizedReason = input.reason ? input.reason.slice(0, 500) : null;
    const result = this.database.prepare(`
      UPDATE agent_command_receipts
      SET state = ?, reason = ?, updated_at = ?
      WHERE owner_id = ? AND agent_id = ? AND generation = ? AND idempotency_key = ?
        AND runtime_epoch = ? AND state = ?
    `).run(
      input.nextState,
      sanitizedReason,
      input.now,
      input.ownerId,
      agentId,
      input.generation,
      idempotencyKey,
      input.runtimeEpoch,
      input.expectedState
    );
    if (result.changes !== 1) {
      throw new HarnessError('CONFLICT', 'command receipt transition conflicted with a concurrent update', 409, true);
    }

    const updated = this.findRow(input.ownerId, agentId, input.generation, idempotencyKey);
    if (!updated) {
      throw new HarnessError('INTERNAL_ERROR', 'failed to load updated command receipt', 500, false);
    }
    return toPublicReceipt(updated);
  }

  /**
   * Startup repair hook: settles any `RESERVED` command receipts left behind by a prior runner epoch
   * to `UNKNOWN` so they never remain permanently wedged after a runner restart.
   */
  markStaleReservedUnknown(currentRuntimeEpoch: number, now: number): number {
    const result = this.database.prepare(`
      UPDATE agent_command_receipts
      SET state = 'UNKNOWN',
          reason = 'runner restarted before command delivery completed',
          updated_at = ?
      WHERE state = 'RESERVED' AND runtime_epoch < ?
    `).run(now, currentRuntimeEpoch);
    return Number(result.changes);
  }

  /** Purges command receipts belonging to a closed/compacted workspace to bound SQLite growth. */
  deleteForWorkspace(ownerId: string, workspaceId: string): number {
    const result = this.database.prepare(`
      DELETE FROM agent_command_receipts
      WHERE owner_id = ? AND workspace_id = ?
    `).run(ownerId, workspaceId);
    return Number(result.changes);
  }

  getReceipt(ownerId: string, agentId: string, generation: number, idempotencyKey: string): AgentCommandReceipt | null {
    const row = this.findRow(ownerId, agentId, generation, idempotencyKey);
    return row ? toPublicReceipt(row) : null;
  }

  listReceipts(ownerId: string, agentId: string, generation: number, limit = 100): AgentCommandReceipt[] {
    const boundedLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
    const rows = this.database.prepare(`
      SELECT owner_id, workspace_id, agent_id, generation, idempotency_key, command_id, attempt_id,
             runtime_epoch, kind, state, actor_source, payload_hash, reason, created_at, updated_at
      FROM agent_command_receipts
      WHERE owner_id = ? AND agent_id = ? AND generation = ?
      ORDER BY created_at ASC, rowid ASC
      LIMIT ?
    `).all(ownerId, agentId, generation, boundedLimit) as ReceiptRow[];
    return rows.map(toPublicReceipt);
  }

  private findRow(ownerId: string, agentId: string, generation: number, idempotencyKey: string): ReceiptRow | undefined {
    return this.database.prepare(`
      SELECT owner_id, workspace_id, agent_id, generation, idempotency_key, command_id, attempt_id,
             runtime_epoch, kind, state, actor_source, payload_hash, reason, created_at, updated_at
      FROM agent_command_receipts
      WHERE owner_id = ? AND agent_id = ? AND generation = ? AND idempotency_key = ?
    `).get(ownerId, agentId, generation, idempotencyKey) as ReceiptRow | undefined;
  }
}
