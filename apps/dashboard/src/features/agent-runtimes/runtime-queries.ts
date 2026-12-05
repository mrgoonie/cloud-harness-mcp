import { type BffEnvelope, bffQuery } from '@/lib/bff-query';
import type { AgentRuntimesListData } from './runtime-model';

/**
 * Capability-driven runtime inventory (`GET /api/v1/agent-runtimes?includeUnavailable=true`).
 * Matches the `agent-runtimes` page-registry warm prefetch key.
 */
export function agentRuntimesQuery() {
  return bffQuery<AgentRuntimesListData>('/agent-runtimes', { includeUnavailable: 'true' });
}

export type AgentRuntimesEnvelope = BffEnvelope<AgentRuntimesListData>;
