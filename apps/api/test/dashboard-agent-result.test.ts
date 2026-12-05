import { createServer, request as httpRequest, type Server } from 'node:http';
import express, { type Response } from 'express';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ApiConfig, RunnerPrincipalSelector, RunnerResponse } from '@cloud-harness/contracts';
import { sendRunnerResponse } from '../src/dashboard-response.js';
import { createDashboardRouter } from '../src/dashboard-router.js';
import type { DashboardRunnerClient } from '../src/dashboard-types.js';

const AGENT_ID = 'agent_0123456789abcdef01234567';
const WORKSPACE_ID = 'ws_0123456789abcdef01234567';
const principal: RunnerPrincipalSelector = { kind: 'external', issuer: 'https://team.cloudflareaccess.com', subject: 'operator' };

const config: ApiConfig = {
  host: '127.0.0.1', port: 3000, authMode: 'cloudflare-access', ownerId: 'owner',
  accessIssuer: 'https://team.cloudflareaccess.com', accessAudience: 'audience',
  accessJwksUrl: 'https://team.cloudflareaccess.com/cdn-cgi/access/certs', runnerUrl: 'http://runner:3001',
  apiKeyAuthEnabled: true, apiKeyGatewayAccessAudience: 'api-key-audience',
  apiKeyGatewayServiceSubject: 'cf-service:d29ya2Vy', apiKeyGatewayPublicUrl: 'https://api.example/mcp',
  runnerToken: 'runner-token-that-is-longer-than-32-characters', publicHosts: ['dashboard.example'],
  allowedOrigins: ['https://dashboard.example'], requestTimeoutMs: 2_000, maxBodyBytes: 65_536,
  mcpGatewayTimeoutMs: 30_000, mcpGatewayMaxResponseBytes: 262_144, mcpGatewayMaxToolsPerServer: 500,
  mcpGatewayMaxSchemaBytes: 65_536, mcpGatewayMaxCatalogBytes: 2_097_152, mcpGatewayMaxTraceRows: 20_000,
  mcpGatewayMaxConnections: 32, mcpGatewayAllowInsecureHttp: false, mcpGatewayAllowPrivateEndpoints: false
};

const VALID_RESULT_DATA = {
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
};

function createResponseRecorder() {
  return {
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
}

const openServers: Server[] = [];
afterEach(async () => {
  for (const srv of openServers.splice(0)) {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

async function startRouter(options: { authenticated: boolean }) {
  const calls: Array<{ operation: string; input: Record<string, unknown>; principal: RunnerPrincipalSelector }> = [];
  const runner = {
    call: vi.fn(async (operation: string, input: Record<string, unknown>, selected: RunnerPrincipalSelector): Promise<RunnerResponse> => {
      calls.push({ operation, input, principal: selected });
      if (operation === 'agent_result') {
        return { ok: true, message: 'Agent result', truncated: false, data: VALID_RESULT_DATA };
      }
      return { ok: true, message: 'ok', truncated: false, data: {} };
    }),
    callInternal: vi.fn(async (): Promise<RunnerResponse> => ({ ok: true, message: 'ok', truncated: false, data: {} })),
    callApiKeys: vi.fn(),
    callEvents: vi.fn()
  } as unknown as DashboardRunnerClient;

  const app = express();
  if (options.authenticated) {
    app.use((req: express.Request & { auth?: unknown }, _res, next) => {
      req.auth = { token: 'cloudflare-access', clientId: 'operator', scopes: [], extra: { principal } };
      next();
    });
  }
  app.use('/dashboard', createDashboardRouter(config, runner));
  const server = createServer(app);
  openServers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('server unavailable');

  const get = (path: string) =>
    new Promise<{ status: number; json: unknown }>((resolve, reject) => {
      const req = httpRequest({ hostname: '127.0.0.1', port: addr.port, path: `/dashboard${path}`, method: 'GET', headers: { host: 'dashboard.example' } }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json: unknown;
          try { if (text) json = JSON.parse(text); } catch { /* non-json */ }
          resolve({ status: res.statusCode ?? 0, json });
        });
      });
      req.on('error', reject);
      req.end();
    });

  return { calls, get };
}

describe('Dashboard BFF agent_result strict validation, projection, and HTTP routing (#681)', () => {
  it('passes schema-valid AgentResultData through sendRunnerResponse', () => {
    const res = createResponseRecorder();
    sendRunnerResponse(res as unknown as Response, 'agent_result', {
      ok: true,
      message: 'Agent result',
      truncated: false,
      data: VALID_RESULT_DATA
    });
    expect(res.statusCode).toBe(200);
    expect((res.body as { data: { outcome: string } }).data.outcome).toBe('UNVERIFIED');
  });

  it('rejects malformed or secret-carrying runner payloads with 502 and maps NOT_SUPPORTED to sanitized 400', () => {
    const badRes = createResponseRecorder();
    sendRunnerResponse(badRes as unknown as Response, 'agent_result', {
      ok: true,
      message: 'Agent result',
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
      message: 'disabled',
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
      message: 'Agent status',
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

  it('routes GET /api/v1/agents/:agentId/result through createDashboardRouter with strict param/query/auth enforcement', async () => {
    const authed = await startRouter({ authenticated: true });

    // Valid call without workspaceId
    const resNoWs = await authed.get(`/api/v1/agents/${AGENT_ID}/result`);
    expect(resNoWs.status).toBe(200);
    expect(authed.calls.at(-1)).toEqual({
      operation: 'agent_result',
      input: { agentId: AGENT_ID },
      principal
    });

    // Valid call with workspaceId
    const resWithWs = await authed.get(`/api/v1/agents/${AGENT_ID}/result?workspaceId=${WORKSPACE_ID}`);
    expect(resWithWs.status).toBe(200);
    expect(authed.calls.at(-1)?.input).toEqual({ agentId: AGENT_ID, workspaceId: WORKSPACE_ID });

    // Unknown query param rejected with 400 (strict query schema)
    const callCountBeforeInvalid = authed.calls.length;
    const resUnknownParam = await authed.get(`/api/v1/agents/${AGENT_ID}/result?extra=1`);
    expect(resUnknownParam.status).toBe(400);

    // Malformed agentId and malformed workspaceId rejected with 400 without calling runner
    const resBadAgent = await authed.get('/api/v1/agents/not-an-agent/result');
    expect(resBadAgent.status).toBe(400);
    const resBadWs = await authed.get(`/api/v1/agents/${AGENT_ID}/result?workspaceId=ws_bad`);
    expect(resBadWs.status).toBe(400);
    expect(authed.calls).toHaveLength(callCountBeforeInvalid);

    // Unauthenticated request refused with 401
    const unauthed = await startRouter({ authenticated: false });
    const resUnauth = await unauthed.get(`/api/v1/agents/${AGENT_ID}/result`);
    expect(resUnauth.status).toBe(401);
    expect(unauthed.calls).toHaveLength(0);
  });
});
