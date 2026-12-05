import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type * as ApiClientModule from '@/lib/api-client';
import { ApiError } from '@/lib/api-client';
import type { AgentResult } from './agent-model';
import { AgentResultPanel, outcomeBadgeProps } from './agent-result-panel';

const api = vi.hoisted(() => ({ get: vi.fn(), request: vi.fn() }));
vi.mock('@/lib/api-client', async (importOriginal) => ({
  ...await importOriginal<typeof ApiClientModule>(),
  apiClient: api
}));

const AGENT_ID = 'agent_0123456789abcdef01234567';
const WS_ID = 'ws_0123456789abcdef01234567';

function renderPanel(props: { enabled: boolean; live?: boolean; follow?: boolean }) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <AgentResultPanel
        agentId={AGENT_ID}
        workspaceId={WS_ID}
        enabled={props.enabled}
        live={props.live ?? false}
        follow={props.follow ?? false}
      />
    </QueryClientProvider>
  );
}

const baseResult: AgentResult = {
  agentId: AGENT_ID,
  workspaceId: WS_ID,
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
  evidence: {
    effects: { intent: 0, dispatched: 0, applied: 3, rejected: 1, unknown: 0 },
    reads: 14
  }
};

beforeEach(() => {
  api.get.mockReset();
});

describe('AgentResultPanel (#681 Scope B)', () => {
  it('makes zero requests and renders nothing when enabled is false (AGENT_AUTONOMY_ENABLED off)', () => {
    const { container } = renderPanel({ enabled: false });
    expect(container).toBeEmptyDOMElement();
    expect(api.get).not.toHaveBeenCalled();
  });

  it('maps every AgentOutcome truthfully and never renders UNVERIFIED as green success', () => {
    expect(outcomeBadgeProps('VERIFIED', true).tone).toBe('success');
    expect(outcomeBadgeProps('UNVERIFIED', true).tone).toBe('warning');
    expect(outcomeBadgeProps('PARTIAL', true).tone).toBe('warning');
    expect(outcomeBadgeProps('BLOCKED', true).tone).toBe('warning');
    expect(outcomeBadgeProps('FAILED', true).tone).toBe('danger');
    expect(outcomeBadgeProps('UNKNOWN_EFFECTS', true).tone).toBe('danger');
    expect(outcomeBadgeProps(null, false).tone).toBe('info');
    expect(outcomeBadgeProps(null, true, true)).toEqual({ status: 'COMPACTED', tone: 'neutral', label: 'Evidence compacted' });
    expect(outcomeBadgeProps(null, true)).toEqual({ status: 'UNAVAILABLE', tone: 'neutral', label: 'Outcome unavailable' });
  });

  it('renders terminal UNVERIFIED verdict with effect-ledger counts vs reads', async () => {
    api.get.mockResolvedValue({ data: baseResult });
    renderPanel({ enabled: true });

    const section = await screen.findByRole('region', { name: 'Structured result' });
    expect(section).toHaveTextContent('Unverified');
    expect(section).toHaveTextContent('None');
    expect(section).toHaveTextContent('Applied');
    expect(section).toHaveTextContent('3');
    expect(section).toHaveTextContent('Rejected');
    expect(section).toHaveTextContent('1');
    expect(section).toHaveTextContent('Reads');
    expect(section).toHaveTextContent('14');
    expect(api.get).toHaveBeenCalledWith(
      `/agents/${AGENT_ID}/result`,
      expect.objectContaining({ query: { workspaceId: WS_ID } })
    );
  });

  it('renders active (ready: false), compacted (outcome: null), and UNKNOWN_EFFECTS states cleanly', async () => {
    api.get.mockResolvedValueOnce({
      data: { ...baseResult, status: 'RUNNING', ready: false, outcome: null, nextAction: 'WAIT', terminalAt: null, durationMs: null }
    });
    const first = renderPanel({ enabled: true, live: true });
    expect(await screen.findByText(/still running/i)).toBeVisible();
    expect(screen.getByText('Wait for completion')).toBeVisible();
    first.unmount();

    api.get.mockResolvedValueOnce({
      data: { ...baseResult, ready: true, outcome: null, nextAction: 'NONE', evidence: null, outcomeUnknown: true, compacted: true }
    });
    const second = renderPanel({ enabled: true });
    expect(await screen.findByText(/effect ledger was purged/i)).toBeVisible();
    expect(screen.getByText('Evidence compacted')).toBeVisible();
    second.unmount();

    api.get.mockResolvedValueOnce({
      data: {
        ...baseResult,
        status: 'INTERRUPTED',
        outcome: 'UNKNOWN_EFFECTS',
        nextAction: 'RECONCILE_EFFECTS',
        terminalReasonCode: 'RUNNER_RESTART',
        terminalReason: 'Runner restarted before settlement'
      }
    });
    renderPanel({ enabled: true });
    expect(await screen.findByText('Unknown effects')).toBeVisible();
    expect(screen.getByText('RUNNER_RESTART')).toBeVisible();
    expect(screen.getByText('Reconcile workspace effects')).toBeVisible();
  });

  it('gracefully omits itself on 400 NOT_SUPPORTED and renders retry alert on 503 error', async () => {
    api.get.mockRejectedValueOnce(new ApiError(400, 'Not enabled.', 'not_supported'));
    const first = renderPanel({ enabled: true });
    await waitFor(() => expect(api.get).toHaveBeenCalledTimes(1));
    expect(first.container).toBeEmptyDOMElement();
    first.unmount();

    api.get.mockRejectedValueOnce(new ApiError(503, 'Unavailable', 'unavailable'));
    renderPanel({ enabled: true });
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not load the structured agent result.');
    expect(screen.getByRole('button', { name: 'Retry' })).toBeVisible();
  });
});
