import type { Response } from 'express';
import { describe, expect, it } from 'vitest';
import type { RunnerResponse } from '@cloud-harness/contracts';
import { sendRunnerResponse } from '../src/dashboard-response.js';

const AGENT_ID = 'agent_0123456789abcdef01234567';
const WORKSPACE_ID = 'ws_0123456789abcdef01234567';

function createResponseRecorder() {
  const res = {
    statusCode: 200,
    body: undefined as unknown,
    status(code: number) {
      this.statusCode = code;
      return this;
    },
    json(payload: unknown) {
      this.body = payload;
      return this;
    }
  };
  return res;
}

describe('Dashboard BFF agent_result strict validation and projection (#681)', () => {
  it('passes schema-valid AgentResultData through sendRunnerResponse', () => {
    const res = createResponseRecorder();
    const runnerResponse: RunnerResponse = {
      ok: true,
      summary: 'Agent result',
      truncated: false,
      data: {
        agentId: AGENT_ID,
        workspaceId: WORKSPACE_ID,
        generation: 1,
        status: 'SUCCEEDED',
        ready: true,
        outcome: 'UNVERIFIED',
        nextAction: 'NONE',
        terminalReason: null,
        terminalReasonCode: null,
        outcomeUnknown: false,
        startedAt: '2026-12-04T12:00:00.000Z',
        terminalAt: '2026-12-04T12:01:00.000Z',
        durationMs: 60_000,
        budget: {
          ttlSeconds: 3_600,
          maxOutputBytes: 1_048_576,
          maxInputTokens: 200_000,
          maxOutputTokens: 32_000,
          maxCostMicros: 5_000_000
        },
        usage: {
          inputTokens: 1_000,
          outputTokens: 400,
          costMicros: 50_000,
          outputBytes: 2_048,
          eventCount: 10,
          toolTimeMs: 2_000,
          wallTimeMs: 60_000
        },
        lease: null,
        lineageSpend: null,
        evidence: {
          effects: { intent: 0, dispatched: 0, applied: 2, rejected: 0, unknown: 0 },
          reads: 5
        }
      }
    };

    sendRunnerResponse(res as unknown as Response, 'agent_result', runnerResponse);
    expect(res.statusCode).toBe(200);
    expect((res.body as { data: { outcome: string } }).data.outcome).toBe('UNVERIFIED');
  });

  it('rejects malformed or secret-carrying runner payloads with 502 and maps NOT_SUPPORTED to sanitized 400', () => {
    const badRes = createResponseRecorder();
    sendRunnerResponse(badRes as unknown as Response, 'agent_result', {
      ok: true,
      summary: 'Agent result',
      truncated: false,
      data: {
        agentId: AGENT_ID,
        extraSecretField: 'sk-should-be-stripped'
      }
    });
    expect(badRes.statusCode).toBe(502);
    expect(JSON.stringify(badRes.body)).not.toContain('sk-should-be-stripped');

    const disabledRes = createResponseRecorder();
    sendRunnerResponse(disabledRes as unknown as Response, 'agent_result', {
      ok: false,
      summary: 'disabled',
      truncated: false,
      error: {
        code: 'NOT_SUPPORTED',
        message: 'raw runner detail',
        retryable: false
      }
    });
    expect(disabledRes.statusCode).toBe(400);
    expect(disabledRes.body).toEqual({
      error: 'not_supported',
      message: 'This feature is not enabled or not supported on this instance.'
    });
  });

  it('projects runtime and resultAvailable on agent_status without leaking unknown fields', () => {
    const res = createResponseRecorder();
    sendRunnerResponse(res as unknown as Response, 'agent_status', {
      ok: true,
      summary: 'Agent status',
      truncated: false,
      data: {
        agentId: AGENT_ID,
        workspaceId: WORKSPACE_ID,
        status: 'SUCCEEDED',
        runtime: 'pi-durable',
        resultAvailable: true,
        ownerId: 'secret-owner-id',
        budget: {},
        usage: {}
      }
    });
    expect(res.statusCode).toBe(200);
    const data = (res.body as { data: Record<string, unknown> }).data;
    expect(data.runtime).toBe('pi-durable');
    expect(data.resultAvailable).toBe(true);
    expect(data.ownerId).toBeUndefined();
  });
});
