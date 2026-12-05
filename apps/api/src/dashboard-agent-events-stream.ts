import type { Response } from 'express';
import {
  AgentEventsDataSchema,
  AgentEventTypeSchema,
  type AgentEventType,
  type AgentStatus,
  type RunnerPrincipalSelector
} from '@cloud-harness/contracts';
import { z } from 'zod';
import { sanitizedDashboardErrorMessage, sendRunnerResponse } from './dashboard-response.js';
import type { DashboardRequest, DashboardRunnerClient } from './dashboard-types.js';

const agentIdSchema = z.string().regex(/^agent_[A-Za-z0-9_-]{20,80}$/);
const workspaceIdSchema = z.string().regex(/^ws_[A-Za-z0-9_-]{20,80}$/);
const decimalCursorSchema = z.string().regex(/^(?:0|[1-9]\d*)$/);
const optionalSingleString = z.string().optional();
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
  maxConcurrentPerPrincipal?: number;
  writeTimeoutMs?: number;
  maxTerminalDrainPages?: number;
};

const DEFAULT_POLL_INTERVAL_MS = 1_000;
const DEFAULT_KEEPALIVE_MS = 15_000;
const DEFAULT_MAX_DURATION_MS = 10 * 60 * 1_000;
const DEFAULT_PAGE_LIMIT = 100;
const DEFAULT_MAX_CONCURRENT_PER_PRINCIPAL = 4;
const DEFAULT_WRITE_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_TERMINAL_DRAIN_PAGES = 20;

const activeStreamsByPrincipal = new Map<string, number>();

function principalStreamKey(selected: RunnerPrincipalSelector): string {
  return selected.kind === 'external' ? `${selected.issuer}\0${selected.subject}` : selected.kind;
}

function acquireStreamSlot(selected: RunnerPrincipalSelector, limit: number): (() => void) | null {
  const key = principalStreamKey(selected);
  const current = activeStreamsByPrincipal.get(key) ?? 0;
  if (current >= limit) return null;
  activeStreamsByPrincipal.set(key, current + 1);
  let released = false;
  return () => {
    if (released) return;
    released = true;
    const count = (activeStreamsByPrincipal.get(key) ?? 1) - 1;
    if (count <= 0) activeStreamsByPrincipal.delete(key);
    else activeStreamsByPrincipal.set(key, count);
  };
}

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
  const rawQueryCursor = request.query.cursor;
  const queryCursor = optionalSingleString.parse(rawQueryCursor);
  const lastEventId = request.header('last-event-id');
  const candidate = (lastEventId && lastEventId.trim().length > 0 ? lastEventId.trim() : queryCursor) ?? '0';
  return decimalCursorSchema.parse(candidate);
}

function resolveOptionalWorkspaceId(request: DashboardRequest): string | undefined {
  const raw = optionalSingleString.parse(request.query.workspaceId);
  if (raw === undefined || raw === '') return undefined;
  return workspaceIdSchema.parse(raw);
}

/**
 * Writes one SSE frame while respecting Node's stream backpressure (`drain`).
 * Returns `false` if the stream closed, aborted, or exceeded `writeTimeoutMs`.
 */
async function writeSseFrame(
  response: Response,
  frame: string,
  signal: AbortSignal,
  writeTimeoutMs: number,
  state: { backpressured: boolean }
): Promise<boolean> {
  if (signal.aborted || response.destroyed || response.writableEnded) return false;
  if (response.write(frame)) return true;
  state.backpressured = true;
  return await new Promise<boolean>((resolve) => {
    const cleanup = (ok: boolean) => {
      state.backpressured = false;
      clearTimeout(timer);
      response.removeListener('drain', onDrain);
      response.removeListener('close', onClose);
      signal.removeEventListener('abort', onClose);
      resolve(ok);
    };
    const onDrain = () => cleanup(true);
    const onClose = () => cleanup(false);
    const timer = setTimeout(() => cleanup(false), writeTimeoutMs);
    timer.unref();
    response.once('drain', onDrain);
    response.once('close', onClose);
    signal.addEventListener('abort', onClose, { once: true });
  });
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
 * - Enforces a per-principal concurrent stream limit (`429` before SSE headers).
 * - Preflights the first page before emitting `200 text/event-stream` headers so `NOT_SUPPORTED`,
 *   `NOT_FOUND`, and `INVALID_INPUT` return standard HTTP JSON error responses.
 * - Respects `response.write()` backpressure so slow subscribers cannot exhaust memory.
 * - Drains remaining pages upon terminal transition before emitting `event: end`, and reports
 *   runner errors as `event: error` with sanitized dashboard error messages.
 */
export async function streamAgentEvents(
  runner: DashboardRunnerClient,
  selected: RunnerPrincipalSelector,
  request: DashboardRequest,
  response: Response,
  options?: AgentEventsStreamOptions
): Promise<void> {
  const agentId = agentIdSchema.parse(request.params.agentId);
  const workspaceId = resolveOptionalWorkspaceId(request);
  const types = parseTypesFilter(request.query.types);
  let cursor = resolveInitialCursor(request);

  const pollIntervalMs = Math.max(25, options?.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS);
  const keepaliveMs = Math.max(50, options?.keepaliveMs ?? DEFAULT_KEEPALIVE_MS);
  const maxDurationMs = Math.max(pollIntervalMs, options?.maxDurationMs ?? DEFAULT_MAX_DURATION_MS);
  const limit = Math.max(1, Math.min(200, options?.pageLimit ?? DEFAULT_PAGE_LIMIT));
  const maxConcurrent = Math.max(1, options?.maxConcurrentPerPrincipal ?? DEFAULT_MAX_CONCURRENT_PER_PRINCIPAL);
  const writeTimeoutMs = Math.max(50, options?.writeTimeoutMs ?? DEFAULT_WRITE_TIMEOUT_MS);
  const maxTerminalDrainPages = Math.max(1, options?.maxTerminalDrainPages ?? DEFAULT_MAX_TERMINAL_DRAIN_PAGES);

  const releaseSlot = acquireStreamSlot(selected, maxConcurrent);
  if (!releaseSlot) {
    response.setHeader('Retry-After', '10');
    response.status(429).json({
      error: 'rate_limited',
      message: 'Too many concurrent event streams are open. Close another tab and try again.'
    });
    return;
  }

  const buildInput = (nextCursor: string): Record<string, unknown> => ({
    agentId,
    ...(workspaceId ? { workspaceId } : {}),
    cursor: nextCursor,
    limit,
    ...(types ? { types } : {})
  });

  try {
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
    const writeState = { backpressured: false };
    const sendFrame = (frame: string) => writeSseFrame(response, frame, abort.signal, writeTimeoutMs, writeState);
    const keepalive = setInterval(() => {
      if (!writeState.backpressured && !abort.signal.aborted && !response.destroyed && !response.writableEnded) {
        response.write(': ping\n\n');
      }
    }, keepaliveMs);
    keepalive.unref();

    const emitPage = async (page: ReturnType<typeof AgentEventsDataSchema.parse>): Promise<boolean> => {
      if (page.truncated) {
        const ok = await sendFrame(
          `id: ${page.retainedBaseCursor}\nevent: retention_gap\ndata: ${JSON.stringify({
            requestedCursor: page.cursor,
            retainedBaseCursor: page.retainedBaseCursor
          })}\n\n`
        );
        if (!ok) return false;
      }
      for (const event of page.events) {
        const ok = await sendFrame(`id: ${event.nextCursor}\nevent: agent_event\ndata: ${JSON.stringify(event)}\n\n`);
        if (!ok) return false;
      }
      cursor = page.nextCursor;
      return true;
    };

    const emitSanitizedError = async (code: string | undefined): Promise<void> => {
      await sendFrame(
        `id: ${cursor}\nevent: error\ndata: ${JSON.stringify({
          code: code ?? 'UNAVAILABLE',
          message: sanitizedDashboardErrorMessage(code)
        })}\n\n`
      );
    };

    try {
      if (!(await emitPage(firstPage))) return;
      let hasMore = firstPage.hasMore;

      while (!abort.signal.aborted && Date.now() - startedAt < maxDurationMs) {
        if (!hasMore) {
          const statusResult = await runner.call(
            'agent_status',
            { agentId, ...(workspaceId ? { workspaceId } : {}) },
            selected
          );
          if (!statusResult.ok) {
            await emitSanitizedError(statusResult.error?.code);
            break;
          }
          const status = statusResult.data && typeof statusResult.data === 'object'
            ? (statusResult.data as { status?: unknown }).status
            : undefined;
          if (typeof status === 'string' && TERMINAL_STATUSES.has(status)) {
            // Drain any final events emitted between our last poll and the terminal status read.
            let drainFailed = false;
            for (let drainPage = 0; drainPage < maxTerminalDrainPages && !abort.signal.aborted; drainPage += 1) {
              const tailResult = await runner.call('agent_events', buildInput(cursor), selected);
              if (!tailResult.ok) {
                await emitSanitizedError(tailResult.error?.code);
                drainFailed = true;
                break;
              }
              const tailPage = AgentEventsDataSchema.parse(tailResult.data);
              const previousCursor = cursor;
              if (!(await emitPage(tailPage))) {
                drainFailed = true;
                break;
              }
              if (!tailPage.hasMore && tailPage.events.length === 0) break;
              if (!tailPage.hasMore && cursor === previousCursor) break;
            }
            if (!drainFailed && !abort.signal.aborted) {
              await sendFrame(
                `id: ${cursor}\nevent: end\ndata: ${JSON.stringify({
                  agentId,
                  cursor,
                  status
                })}\n\n`
              );
            }
            break;
          }
          await delay(pollIntervalMs, abort.signal);
          if (abort.signal.aborted) break;
        }

        const nextResult = await runner.call('agent_events', buildInput(cursor), selected);
        if (!nextResult.ok) {
          await emitSanitizedError(nextResult.error?.code);
          break;
        }
        const nextPage = AgentEventsDataSchema.parse(nextResult.data);
        if (!(await emitPage(nextPage))) break;
        hasMore = nextPage.hasMore;
      }
    } finally {
      clearInterval(keepalive);
      request.removeListener('close', stop);
      response.removeListener('close', stop);
      if (!response.writableEnded) response.end();
    }
  } finally {
    releaseSlot();
  }
}
