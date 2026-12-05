import { EventEmitter } from 'node:events';
import type { Response } from 'express';
import { describe, expect, it } from 'vitest';
import {
  AGENT_EVENT_SCHEMA_VERSION,
  CODING_RUNTIME_ADAPTER_API_VERSION,
  type RunnerPrincipalSelector,
  type RunnerResponse
} from '@cloud-harness/contracts';
import { streamAgentEvents } from '../src/dashboard-agent-events-stream.js';
import { sendRunnerResponse } from '../src/dashboard-response.js';
import type { DashboardRequest, DashboardRunnerClient } from '../src/dashboard-types.js';
import { LocalWorkspaceBackend } from '../src/local/local-workspace-backend.js';

const AGENT_ID = 'agent_0123456789abcdef01234567';
const WORKSPACE_ID = 'ws_0123456789abcdef01234567';
const ATTEMPT_ID = 'att_0123456789abcdef01234567';
const OWNER: RunnerPrincipalSelector = { kind: 'external', issuer: 'https://auth.example.com', subject: 'owner-1' };

class MockSseResponse extends EventEmitter {
  statusCode = 200;
  headers: Record<string, unknown> = {};
  headersSent = false;
  writableEnded = false;
  destroyed = false;
  body = '';
  jsonBody: unknown;
  pauseNextWrite = false;

  status(code: number) {
    this.statusCode = code;
    return this;
  }

  json(payload: unknown) {
    this.headersSent = true;
    this.writableEnded = true;
    this.jsonBody = payload;
    return this;
  }

  setHeader(name: string, value: unknown) {
    this.headers[name.toLowerCase()] = value;
  }

  writeHead(code: number, headers: Record<string, unknown>) {
    this.statusCode = code;
    this.headersSent = true;
    for (const [k, v] of Object.entries(headers)) this.headers[k.toLowerCase()] = v;
    return this;
  }

  flushHeaders() {
    this.headersSent = true;
  }

  write(chunk: string) {
    this.body += chunk;
    if (this.pauseNextWrite) {
      this.pauseNextWrite = false;
      setTimeout(() => this.emit('drain'), 10);
      return false;
    }
    return true;
  }

  end() {
    this.writableEnded = true;
    return this;
  }
}

function makeRequest(options?: {
  query?: Record<string, unknown>;
  headers?: Record<string, string>;
}): DashboardRequest {
  const emitter = new EventEmitter() as unknown as DashboardRequest;
  emitter.params = { agentId: AGENT_ID };
  emitter.query = (options?.query ?? {}) as DashboardRequest['query'];
  const headerMap = new Map(
    Object.entries(options?.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v])
  );
  emitter.header = ((name: string) => headerMap.get(name.toLowerCase())) as DashboardRequest['header'];
  return emitter;
}

function sampleEvent(cursor: string, nextCursor: string, text: string) {
  return {
    schemaVersion: AGENT_EVENT_SCHEMA_VERSION,
    eventId: `aev_${cursor.padStart(24, '0')}`,
    cursor,
    nextCursor,
    timestamp: '2026-12-04T12:00:00.000Z',
    source: 'runtime' as const,
    type: 'lifecycle' as const,
    missionId: null,
    lineageRootId: AGENT_ID,
    runId: AGENT_ID,
    attemptId: ATTEMPT_ID,
    agentId: AGENT_ID,
    generation: 1,
    workspaceId: WORKSPACE_ID,
    payload: { kind: 'lifecycle', text }
  };
}

function pageResponse(cursor: string, nextCursor: string, events: unknown[], opts?: { truncated?: boolean; hasMore?: boolean; retainedBaseCursor?: string }): RunnerResponse {
  return {
    ok: true,
    message: 'Agent events',
    truncated: opts?.truncated ?? false,
    data: {
      identity: {
        missionId: null,
        lineageRootId: AGENT_ID,
        runId: AGENT_ID,
        attemptId: ATTEMPT_ID,
        agentId: AGENT_ID,
        generation: 1,
        workspaceId: WORKSPACE_ID
      },
      cursor,
      nextCursor,
      retainedBaseCursor: opts?.retainedBaseCursor ?? '0',
      events,
      truncated: opts?.truncated ?? false,
      hasMore: opts?.hasMore ?? false
    }
  };
}

describe('Dashboard agent runtimes & SSE agent event replay (#416)', () => {
  it('validates agent_runtimes_list through strict dashboard response projection and uses sanitized NOT_SUPPORTED message', () => {
    const response = new MockSseResponse();
    sendRunnerResponse(response as unknown as Response, 'agent_runtimes_list', {
      ok: true,
      message: 'Agent runtimes listed',
      truncated: false,
      data: {
        defaultRuntimeId: 'pi-coding',
        runtimes: [
          {
            runtimeId: 'pi-coding',
            displayName: 'Pi Coding Agent',
            vendor: 'Cloud Harness (Pi)',
            category: 'builtin',
            adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
            defaultForWorkspace: true,
            capabilities: {
              sessionPersisted: false,
              sessionContinuable: false,
              runResumable: false,
              attemptRecoverable: false,
              streamingEvents: true,
              structuredJsonOutput: true,
              steering: { support: 'supported' },
              followUp: { support: 'supported' },
              cancellation: { support: 'supported' },
              nativeToolExecution: false,
              permissionPresets: ['review-only'],
              requiresVendorEgress: false,
              requiresNetworkNone: true,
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
            }
          }
        ]
      }
    });
    expect(response.statusCode).toBe(200);
    expect((response.jsonBody as { data: { defaultRuntimeId: string } }).data.defaultRuntimeId).toBe('pi-coding');

    const unsupportedRes = new MockSseResponse();
    sendRunnerResponse(unsupportedRes as unknown as Response, 'agent_events', {
      ok: false,
      message: 'raw internal detail',
      error: { code: 'NOT_SUPPORTED', message: 'raw internal detail', retryable: false },
      truncated: false
    });
    expect(unsupportedRes.statusCode).toBe(400);
    expect(unsupportedRes.jsonBody).toEqual({
      error: 'not_supported',
      message: 'This feature is not enabled or not supported on this instance.'
    });
  });

  it('drains final events on terminal transition before emitting event: end, handles Last-Event-ID + backpressure', async () => {
    const calls: Array<{ op: string; input: Record<string, unknown> }> = [];
    const runner = {
      async call(op: string, input: Record<string, unknown>): Promise<RunnerResponse> {
        calls.push({ op, input });
        if (op === 'agent_events' && input.cursor === '50') {
          return pageResponse('50', '150', [sampleEvent('100', '150', 'started')], {
            truncated: true,
            retainedBaseCursor: '100'
          });
        }
        if (op === 'agent_status') {
          return {
            ok: true,
            message: 'Agent status',
            truncated: false,
            data: { agentId: AGENT_ID, status: 'SUCCEEDED' }
          };
        }
        if (op === 'agent_events' && input.cursor === '150') {
          return pageResponse('150', '220', [sampleEvent('150', '220', 'final-terminal-event')], {
            retainedBaseCursor: '100'
          });
        }
        if (op === 'agent_events' && input.cursor === '220') {
          return pageResponse('220', '220', [], { retainedBaseCursor: '100' });
        }
        throw new Error(`unexpected runner call: ${op} cursor=${String(input.cursor)}`);
      }
    } as unknown as DashboardRunnerClient;

    const response = new MockSseResponse();
    response.pauseNextWrite = true;
    await streamAgentEvents(
      runner,
      OWNER,
      makeRequest({ headers: { 'Last-Event-ID': '50' }, query: { workspaceId: WORKSPACE_ID, types: 'lifecycle' } }),
      response as unknown as Response,
      { pollIntervalMs: 25, keepaliveMs: 50, maxDurationMs: 500 }
    );

    expect(response.statusCode).toBe(200);
    expect(response.headers['content-type']).toBe('text/event-stream; charset=utf-8');
    expect(response.body).toContain('event: retention_gap');
    expect(response.body).toContain('final-terminal-event');
    expect(response.body.indexOf('final-terminal-event')).toBeLessThan(response.body.indexOf('event: end'));
    expect(response.body).toContain('id: 220\nevent: end');
    expect(response.writableEnded).toBe(true);
  });

  it('emits sanitized event: error (never event: end or raw runner text) when agent_status fails', async () => {
    const runner = {
      async call(op: string): Promise<RunnerResponse> {
        if (op === 'agent_events') {
          return pageResponse('0', '50', [sampleEvent('0', '50', 'started')]);
        }
        return {
          ok: false,
          message: 'SECRET_RUNNER_DIAGNOSTIC_TEXT',
          error: { code: 'UNAVAILABLE', message: 'SECRET_RUNNER_DIAGNOSTIC_TEXT', retryable: true },
          truncated: false
        };
      }
    } as unknown as DashboardRunnerClient;

    const response = new MockSseResponse();
    await streamAgentEvents(runner, OWNER, makeRequest(), response as unknown as Response, {
      pollIntervalMs: 25,
      keepaliveMs: 50,
      maxDurationMs: 500
    });

    expect(response.body).toContain('event: error');
    expect(response.body).not.toContain('event: end');
    expect(response.body).not.toContain('SECRET_RUNNER_DIAGNOSTIC_TEXT');
    expect(response.body).toContain('temporarily unavailable');
  });

  it('enforces per-principal concurrent SSE stream cap (429) and rejects malformed array query params', async () => {
    // Reject array workspaceId / cursor
    const runner = {
      async call(): Promise<RunnerResponse> {
        return pageResponse('0', '0', []);
      }
    } as unknown as DashboardRunnerClient;

    await expect(
      streamAgentEvents(runner, OWNER, makeRequest({ query: { workspaceId: [WORKSPACE_ID, WORKSPACE_ID] } }), new MockSseResponse() as unknown as Response)
    ).rejects.toThrow();
    await expect(
      streamAgentEvents(runner, OWNER, makeRequest({ query: { cursor: ['0', '1'] } }), new MockSseResponse() as unknown as Response)
    ).rejects.toThrow();

    // Enforce concurrent limit of 1 for a dedicated principal
    const limitedOwner: RunnerPrincipalSelector = { kind: 'external', issuer: 'https://auth.example.com', subject: 'limited-owner' };
    let releaseFirst!: () => void;
    const blockingRunner = {
      async call(): Promise<RunnerResponse> {
        await new Promise<void>((resolve) => { releaseFirst = resolve; });
        return {
          ok: false,
          message: 'stopped',
          error: { code: 'NOT_FOUND', message: 'stopped', retryable: false },
          truncated: false
        };
      }
    } as unknown as DashboardRunnerClient;

    const firstRes = new MockSseResponse();
    const firstStream = streamAgentEvents(blockingRunner, limitedOwner, makeRequest(), firstRes as unknown as Response, {
      maxConcurrentPerPrincipal: 1
    });

    const secondRes = new MockSseResponse();
    await streamAgentEvents(blockingRunner, limitedOwner, makeRequest(), secondRes as unknown as Response, {
      maxConcurrentPerPrincipal: 1
    });
    expect(secondRes.statusCode).toBe(429);
    expect(secondRes.jsonBody).toMatchObject({ error: 'rate_limited' });

    releaseFirst();
    await firstStream;
  });

  it('refuses agent_runtimes_list cleanly in local stdio mode', async () => {
    const backend = new LocalWorkspaceBackend(process.cwd(), {
      transport: 'stdio',
      workspace: process.cwd(),
      gitNetwork: false,
      gitPush: false,
      env: [],
      help: false,
      version: false
    });
    try {
      const res = await backend.call('agent_runtimes_list', {});
      expect(res.ok).toBe(false);
      expect(res.error?.code).toBe('INVALID_INPUT');
    } finally {
      await backend.close();
    }
  });
});
