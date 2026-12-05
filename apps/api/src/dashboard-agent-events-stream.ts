import type { Response } from 'express';
import {
  AgentEventsDataSchema,
  AgentEventTypeSchema,
  type AgentEventType,
  type AgentStatus,
  type RunnerPrincipalSelector
} from '@cloud-harness/contracts';
import { z } from 'zod';
import { sendRunnerResponse } from './dashboard-response.js';
import type { DashboardRequest, DashboardRunnerClient } from './dashboard-types.js';

const agentIdSchema = z.string().regex(/^agent_[A-Za-z0-9_-]{20,80}$/);
const workspaceIdSchema = z.string().regex(/^ws_[A-Za-z0-9_-]{20,80}$/);
const decimalCursorSchema = z.string().regex(/^(?:0|[1-9]\d*)$/);
const TERMINAL_STATUSES: ReadonlySet<string> = new Set<AgentStatus>([
  'SUCCEEDED',
  'FAILED',
  'CANCELLED',
  'TIMED_OUT',
  'LIMIT_EXCEEDED',
  'INTERRUPTED'
]);

export type AgentEventsStreamOptions = {
  pollIntervalMs?: number;
  keepaliveMs?: number;
  maxDurationMs?: number;
  pageLimit?: number;
};

const DEFAULT_POLL_INTERVAL_MS = 1_000;
const DEFAULT_KEEPALIVE_MS = 15_000;
const DEFAULT_MAX_DURATION_MS = 10 * 60 * 1_000;
const DEFAULT_PAGE_LIMIT = 100;

function parseTypesFilter(raw: unknown): AgentEventType[] | undefined {
  if (raw === undefined || raw === '') return undefined;
  const parts = (Array.isArray(raw) ? raw : [raw])
    .flatMap((entry) => (typeof entry === 'string' ? entry.split(',') : [entry]))
    .map((entry) => (typeof entry === 'string' ? entry.trim() : entry))
    .filter((entry) => entry !== '');
  if (parts.length === 0) return undefined;
  const parsed = z.array(AgentEventTypeSchema).min(1).max(AgentEventTypeSchema.options.length).parse(parts);
  return [...new Set(parsed)];
}

function resolveInitialCursor(request: DashboardRequest): string {
  const lastEventId = request.header('last-event-id');
  const queryCursor = typeof request.query.cursor === 'string' ? request.query.cursor : undefined;
  const candidate = (lastEventId && lastEventId.trim().length > 0 ? lastEventId.trim() : queryCursor) ?? '0';
  return decimalCursorSchema.parse(candidate);
}

function writeSseFrame(response: Response, frame: string): boolean {
  if (response.destroyed || response.writableEnded) return false;
  response.write(frame);
  return true;
}

function delay(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) { resolve(); return; }
    const onAbort = () => { clearTimeout(timer); resolve(); };
    const timer = setTimeout(() => { signal.removeEventListener('abort', onAbort); resolve(); }, ms);
    timer.unref();
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * Principal-scoped SSE replay handler for `GET /api/v1/agents/:agentId/events/stream` (#416).
 *
 * Preflights the first page before emitting `200 text/event-stream` headers so `NOT_SUPPORTED`
 * (when `AGENT_EVENTS_V2` is off), `NOT_FOUND` (missing or foreign agent), and `INVALID_INPUT`
 * return standard HTTP JSON error responses. Reconnects cleanly via `Last-Event-ID` or `?cursor=`,
 * emits `retention_gap` when `truncated: true`, and stops automatically once the agent reaches a
 * terminal status and all retained events have been drained.
 */
export async function streamAgentEvents(
  runner: DashboardRunnerClient,
  selected: RunnerPrincipalSelector,
  request: DashboardRequest,
  response: Response,
  options?: AgentEventsStreamOptions
): Promise<void> {
  const agentId = agentIdSchema.parse(request.params.agentId);
  const workspaceId = typeof request.query.workspaceId === 'string' && request.query.workspaceId.length > 0
    ? workspaceIdSchema.parse(request.query.workspaceId)
    : undefined;
  const types = parseTypesFilter(request.query.types);
  let cursor = resolveInitialCursor(request);

  const pollIntervalMs = Math.max(25, options?.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS);
  const keepaliveMs = Math.max(50, options?.keepaliveMs ?? DEFAULT_KEEPALIVE_MS);
  const maxDurationMs = Math.max(pollIntervalMs, options?.maxDurationMs ?? DEFAULT_MAX_DURATION_MS);
  const limit = Math.max(1, Math.min(200, options?.pageLimit ?? DEFAULT_PAGE_LIMIT));

  const buildInput = (nextCursor: string): Record<string, unknown> => ({
    agentId,
    ...(workspaceId ? { workspaceId } : {}),
    cursor: nextCursor,
    limit,
    ...(types ? { types } : {})
  });

  // Preflight first page before committing SSE headers so errors surface as normal HTTP codes.
  const firstResult = await runner.call('agent_events', buildInput(cursor), selected);
  if (!firstResult.ok) {
    sendRunnerResponse(response, 'agent_events', firstResult);
    return;
  }
  const firstPage = AgentEventsDataSchema.parse(firstResult.data);

  const abort = new AbortController();
  const stop = () => abort.abort();
  request.once('close', stop);
  response.once('close', stop);

  response.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-store, no-transform',
    'x-accel-buffering': 'no'
  });
  response.flushHeaders();

  const startedAt = Date.now();
  const keepalive = setInterval(() => { writeSseFrame(response, ': ping\n\n'); }, keepaliveMs);
  keepalive.unref();

  const emitPage = (page: ReturnType<typeof AgentEventsDataSchema.parse>): void => {
    if (page.truncated) {
      writeSseFrame(
        response,
        `id: ${page.retainedBaseCursor}\nevent: retention_gap\ndata: ${JSON.stringify({
          requestedCursor: page.cursor,
          retainedBaseCursor: page.retainedBaseCursor
        })}\n\n`
      );
    }
    for (const event of page.events) {
      if (abort.signal.aborted) break;
      writeSseFrame(response, `id: ${event.nextCursor}\nevent: agent_event\ndata: ${JSON.stringify(event)}\n\n`);
    }
    cursor = page.nextCursor;
  };

  try {
    emitPage(firstPage);
    let hasMore = firstPage.hasMore;

    while (!abort.signal.aborted && Date.now() - startedAt < maxDurationMs) {
      if (!hasMore) {
        const statusResult = await runner.call(
          'agent_status',
          { agentId, ...(workspaceId ? { workspaceId } : {}) },
          selected
        );
        const status = statusResult.ok && statusResult.data && typeof statusResult.data === 'object'
          ? (statusResult.data as { status?: unknown }).status
          : undefined;
        if (!statusResult.ok || (typeof status === 'string' && TERMINAL_STATUSES.has(status))) {
          writeSseFrame(
            response,
            `id: ${cursor}\nevent: end\ndata: ${JSON.stringify({
              agentId,
              cursor,
              status: typeof status === 'string' ? status : null
            })}\n\n`
          );
          break;
        }
        await delay(pollIntervalMs, abort.signal);
        if (abort.signal.aborted) break;
      }

      const nextResult = await runner.call('agent_events', buildInput(cursor), selected);
      if (!nextResult.ok) {
        writeSseFrame(
          response,
          `id: ${cursor}\nevent: error\ndata: ${JSON.stringify({
            code: nextResult.error?.code ?? 'UNAVAILABLE',
            message: nextResult.error?.message ?? nextResult.message
          })}\n\n`
        );
        break;
      }
      const nextPage = AgentEventsDataSchema.parse(nextResult.data);
      emitPage(nextPage);
      hasMore = nextPage.hasMore;
    }
  } finally {
    clearInterval(keepalive);
    request.removeListener('close', stop);
    response.removeListener('close', stop);
    if (!response.writableEnded) response.end();
  }
}
