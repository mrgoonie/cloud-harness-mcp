import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { DetailList } from '@/components/data/detail-list';
import { Section } from '@/components/data/section';
import { StatusBadge, type StatusTone } from '@/components/data/status-badge';
import { Button } from '@/components/ui/button';
import { ApiError } from '@/lib/api-client';
import { formatDuration, formatNumber } from '@/lib/format';
import { POLL_INTERVALS } from '@/lib/query-client';
import type { AgentNextAction, AgentOutcome } from './agent-model';
import { agentResultQuery } from './agent-queries';

const OUTCOME_TONE: Record<AgentOutcome, StatusTone> = {
  VERIFIED: 'success',
  UNVERIFIED: 'warning',
  PARTIAL: 'warning',
  BLOCKED: 'warning',
  FAILED: 'danger',
  UNKNOWN_EFFECTS: 'danger'
};

const OUTCOME_LABEL: Record<AgentOutcome, string> = {
  VERIFIED: 'Verified',
  UNVERIFIED: 'Unverified',
  PARTIAL: 'Partial',
  BLOCKED: 'Blocked',
  FAILED: 'Failed',
  UNKNOWN_EFFECTS: 'Unknown effects'
};

const OUTCOME_DESCRIPTION: Record<AgentOutcome, string> = {
  VERIFIED: 'The runner verified the requested outcome against its checks.',
  UNVERIFIED: 'The run completed without an automated verification check; review the changes and effect ledger before accepting.',
  PARTIAL: 'The run stopped before finishing all work; inspect or continue if supported.',
  BLOCKED: 'The run stopped because an approval or prerequisite blocked progress.',
  FAILED: 'The run ended in a failure state; inspect the terminal reason and effect ledger.',
  UNKNOWN_EFFECTS: 'One or more side-effecting actions could not be confirmed settled; inspect the workspace before retrying.'
};

const NEXT_ACTION_LABEL: Record<AgentNextAction, string> = {
  WAIT: 'Wait for completion',
  NONE: 'None',
  RECONCILE_EFFECTS: 'Reconcile workspace effects',
  RAISE_BUDGET: 'Raise budget limits',
  CONTINUE: 'Continue session',
  INSPECT_LOGS: 'Inspect logs'
};

export function outcomeBadgeProps(outcome: AgentOutcome | null, ready: boolean, compacted?: true): { status: string; tone: StatusTone; label: string } {
  if (!ready) return { status: 'RUNNING', tone: 'info', label: 'In progress' };
  if (compacted === true) return { status: 'COMPACTED', tone: 'neutral', label: 'Evidence compacted' };
  if (outcome === null) return { status: 'UNAVAILABLE', tone: 'neutral', label: 'Outcome unavailable' };
  return { status: outcome, tone: OUTCOME_TONE[outcome], label: OUTCOME_LABEL[outcome] };
}

/**
 * Runner-verified structured Agent Result panel (#681).
 *
 * Only queries `GET /api/v1/agents/:agentId/result` when `enabled` is true (`resultAvailable: true`),
 * keeping zero extra reads when `AGENT_AUTONOMY_ENABLED` is off. Gracefully omits itself on
 * `400` (`NOT_SUPPORTED`) or `404` (older runner or expired record), and never renders `UNVERIFIED`
 * as verified green.
 */
export function AgentResultPanel({
  agentId,
  workspaceId,
  enabled,
  live,
  follow
}: {
  agentId: string;
  workspaceId: string | undefined;
  enabled: boolean;
  live: boolean;
  follow: boolean;
}) {
  const resultQuery = useQuery({
    ...agentResultQuery(agentId, workspaceId),
    enabled,
    refetchInterval: (query) => (enabled && follow && live && query.state.data?.data?.ready !== true ? POLL_INTERVALS.live : false),
    refetchIntervalInBackground: false
  });

  if (!enabled) return null;

  if (resultQuery.error instanceof ApiError && (resultQuery.error.status === 400 || resultQuery.error.status === 404)) {
    return null;
  }

  if (resultQuery.isError) {
    return (
      <Section title="Structured result" id="agent-result">
        <div role="alert" className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm">
          <span>Could not load the structured agent result.</span>
          <Button type="button" variant="outline" size="sm" onClick={() => void resultQuery.refetch()}>
            Retry
          </Button>
        </div>
      </Section>
    );
  }

  const result = resultQuery.data?.data;
  if (!result) return null;

  const badge = outcomeBadgeProps(result.outcome, result.ready, result.compacted);
  const summaryNote = !result.ready
    ? 'This agent is still running. A runner verdict will be recorded once execution settles.'
    : result.compacted === true
      ? 'This agent was compacted and its effect ledger was purged, so no verdict is inferred from its status.'
      : result.outcome === null
        ? 'No runner verdict was recorded for this run.'
        : OUTCOME_DESCRIPTION[result.outcome];

  const effects = result.evidence?.effects ?? null;

  return (
    <Section
      title="Structured result"
      id="agent-result"
      description="Runner-recorded verdict derived from persisted terminal state and the effect ledger."
      actions={<StatusBadge status={badge.status} tone={badge.tone} label={badge.label} />}
    >
      <p className="text-sm text-muted-foreground">{summaryNote}</p>

      <DetailList items={[
        { label: 'Next action', value: NEXT_ACTION_LABEL[result.nextAction] ?? result.nextAction },
        { label: 'Duration', value: typeof result.durationMs === 'number' ? formatDuration(result.durationMs) : 'Not reported' },
        { label: 'Reason code', value: result.terminalReasonCode ?? 'None', mono: Boolean(result.terminalReasonCode) },
        { label: 'Terminal reason', value: result.terminalReason ?? 'Not reported' },
        ...(result.runtime ? [{ label: 'Runtime', value: result.runtime, mono: true }] : []),
        ...(result.continuedFrom
          ? [{
              label: 'Continued from',
              mono: true,
              value: (
                <Link
                  to="/agents/$agentId"
                  params={{ agentId: result.continuedFrom }}
                  search={result.workspaceId ? { workspaceId: result.workspaceId } : {}}
                  className="hover:underline"
                >
                  {result.continuedFrom}
                </Link>
              )
            }]
          : [])
      ]} />

      {effects ? (
        <div className="grid gap-2">
          <h3 className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Effect ledger evidence</h3>
          <dl className="grid grid-cols-2 gap-2 text-sm sm:grid-cols-6">
            <div className="rounded-md border bg-background p-2.5">
              <dt className="text-xs text-muted-foreground">Applied</dt>
              <dd className="font-medium tabular-nums">{formatNumber(effects.applied)}</dd>
            </div>
            <div className="rounded-md border bg-background p-2.5">
              <dt className="text-xs text-muted-foreground">Dispatched</dt>
              <dd className="font-medium tabular-nums">{formatNumber(effects.dispatched)}</dd>
            </div>
            <div className="rounded-md border bg-background p-2.5">
              <dt className="text-xs text-muted-foreground">Intent</dt>
              <dd className="font-medium tabular-nums">{formatNumber(effects.intent)}</dd>
            </div>
            <div className="rounded-md border bg-background p-2.5">
              <dt className="text-xs text-muted-foreground">Rejected</dt>
              <dd className="font-medium tabular-nums">{formatNumber(effects.rejected)}</dd>
            </div>
            <div className="rounded-md border bg-background p-2.5">
              <dt className="text-xs text-muted-foreground">Unknown</dt>
              <dd className="font-medium tabular-nums">{formatNumber(effects.unknown)}</dd>
            </div>
            <div className="rounded-md border bg-background p-2.5">
              <dt className="text-xs text-muted-foreground">Reads</dt>
              <dd className="font-medium tabular-nums">{formatNumber(result.evidence?.reads ?? 0)}</dd>
            </div>
          </dl>
        </div>
      ) : null}
    </Section>
  );
}
