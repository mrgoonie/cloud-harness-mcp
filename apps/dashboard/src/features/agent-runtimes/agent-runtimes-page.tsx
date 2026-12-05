import { useQuery } from '@tanstack/react-query';
import { CpuIcon, ExternalLinkIcon } from 'lucide-react';
import { useState } from 'react';
import { DetailList } from '@/components/data/detail-list';
import { Section } from '@/components/data/section';
import { StatusBadge } from '@/components/data/status-badge';
import { AsyncStatus } from '@/components/feedback/async-status';
import { EmptyState } from '@/components/feedback/empty-state';
import { Button } from '@/components/ui/button';
import { formatDateTime } from '@/lib/format';
import {
  authBillingLabel,
  authMethodLabel,
  authSupportBadge,
  controlSupportLabel,
  runtimeCategoryLabel,
  runtimeHealthBadge,
  runtimeNetworkSummary,
  runtimeTraceSummary,
  runtimeVersionSummary,
  safeDocumentationHref,
  sortRuntimes,
  type RuntimeCategory,
  type RuntimeDescriptor
} from './runtime-model';
import { type AgentRuntimesEnvelope, agentRuntimesQuery } from './runtime-queries';

type CategoryFilter = 'all' | RuntimeCategory;

const CATEGORY_FILTERS: ReadonlyArray<{ id: CategoryFilter; label: string }> = [
  { id: 'all', label: 'All runtimes' },
  { id: 'builtin', label: 'Built-in' },
  { id: 'managed_cli', label: 'Managed CLIs' },
  { id: 'remote_provider', label: 'Remote providers' }
];

/**
 * Capability-driven Agent Runtimes settings page (`/settings/agent-runtimes`, #681 Scope A).
 *
 * Every card, network boundary badge, version bound, trace-coverage warning, and authentication
 * capability row is rendered strictly from the `RuntimeDescriptor` payload returned by the runner.
 * No credentials or secret values are ever displayed or stored here.
 */
export function AgentRuntimesPage() {
  const [category, setCategory] = useState<CategoryFilter>('all');
  const query = useQuery(agentRuntimesQuery());

  return (
    <AsyncStatus query={query} label="agent runtimes">
      {(body: AgentRuntimesEnvelope) => {
        const all = sortRuntimes(body.data.runtimes);
        const readyCount = all.filter((runtime) => runtime.health.status === 'ready').length;
        const filtered = category === 'all' ? all : all.filter((runtime) => runtime.category === category);

        return (
          <div className="grid gap-(--stack-gap) animate-in fade-in-0 duration-(--motion-base)">
            <Section
              title="Runtime overview"
              id="agent-runtimes-overview"
              description="Discovered coding runtimes on this runner, ordered by workspace default and readiness."
            >
              <DetailList items={[
                { label: 'Default workspace runtime', value: body.data.defaultRuntimeId, mono: true },
                { label: 'Ready runtimes', value: `${readyCount} of ${all.length}` }
              ]} />

              <div role="group" aria-label="Filter runtimes by category" className="flex flex-wrap gap-2">
                {CATEGORY_FILTERS.map((option) => (
                  <Button
                    key={option.id}
                    type="button"
                    size="sm"
                    variant={category === option.id ? 'default' : 'outline'}
                    aria-pressed={category === option.id}
                    onClick={() => setCategory(option.id)}
                  >
                    {option.label}
                  </Button>
                ))}
              </div>
            </Section>

            {filtered.length === 0 ? (
              <EmptyState
                icon={CpuIcon}
                title={all.length === 0 ? 'No coding runtimes reported' : 'No runtimes match this category'}
                description={
                  all.length === 0
                    ? 'The runner did not report any registered coding runtime adapters.'
                    : 'Choose another category filter to view installed or available runtimes.'
                }
                action={
                  category !== 'all' ? (
                    <Button type="button" variant="outline" size="sm" onClick={() => setCategory('all')}>
                      Show all runtimes
                    </Button>
                  ) : undefined
                }
              />
            ) : (
              filtered.map((descriptor) => <RuntimeDescriptorCard key={descriptor.runtimeId} descriptor={descriptor} />)
            )}
          </div>
        );
      }}
    </AsyncStatus>
  );
}

function RuntimeDescriptorCard({ descriptor }: { descriptor: RuntimeDescriptor }) {
  const health = runtimeHealthBadge(descriptor.health.status);
  const network = runtimeNetworkSummary(descriptor.capabilities);
  const trace = runtimeTraceSummary(descriptor.capabilities);
  const docsHref = safeDocumentationHref(descriptor.documentationUrl);

  return (
    <Section
      title={descriptor.displayName}
      id={`runtime-${descriptor.runtimeId}`}
      description={`${descriptor.vendor} · ${runtimeCategoryLabel(descriptor.category)} · ${descriptor.runtimeId}`}
      actions={(
        <div className="flex flex-wrap items-center gap-2">
          {descriptor.defaultForWorkspace ? <StatusBadge status="DEFAULT" tone="info" label="Default" /> : null}
          <StatusBadge status={descriptor.health.status} tone={health.tone} label={health.label} />
        </div>
      )}
    >
      {descriptor.health.reason ? (
        <p className="text-sm text-muted-foreground">{descriptor.health.reason}</p>
      ) : null}

      <div className="flex flex-wrap gap-2">
        <StatusBadge status={network.label} tone={network.tone} label={network.label} />
        <StatusBadge status={trace.label} tone={trace.tone} label={trace.label} />
        {descriptor.versionPolicy.provenanceVerified ? (
          <StatusBadge status="VERIFIED" tone="success" label="Provenance verified" />
        ) : null}
      </div>

      <DetailList items={[
        { label: 'Runtime ID', value: descriptor.runtimeId, mono: true },
        { label: 'Installed version', value: runtimeVersionSummary(descriptor), mono: true },
        { label: 'Last known good', value: descriptor.versionPolicy.lastKnownGoodVersion ?? 'None', mono: Boolean(descriptor.versionPolicy.lastKnownGoodVersion) },
        { label: 'Network boundary', value: network.detail },
        { label: 'Trace coverage', value: trace.detail },
        { label: 'Session persistence', value: descriptor.capabilities.sessionPersisted ? 'Persisted' : 'Ephemeral' },
        { label: 'Session continuation', value: descriptor.capabilities.sessionContinuable ? 'Supported' : 'Unsupported' },
        { label: 'Durable run resume', value: descriptor.capabilities.runResumable ? 'Supported' : 'Unsupported' },
        { label: 'Attempt recovery', value: descriptor.capabilities.attemptRecoverable ? 'Supported' : 'Unsupported' },
        { label: 'Steering', value: controlSupportLabel(descriptor.capabilities.steering) },
        { label: 'Follow-up', value: controlSupportLabel(descriptor.capabilities.followUp) },
        { label: 'Cancellation', value: controlSupportLabel(descriptor.capabilities.cancellation) },
        {
          label: 'Permission presets',
          value: descriptor.capabilities.permissionPresets.length > 0 ? descriptor.capabilities.permissionPresets.join(', ') : 'None',
          mono: descriptor.capabilities.permissionPresets.length > 0
        },
        { label: 'Last health check', value: formatDateTime(descriptor.health.checkedAt) }
      ]} />

      <div className="grid gap-2">
        <h3 className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Authentication methods</h3>
        <div className="overflow-x-auto rounded-md border">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b bg-muted/40 text-xs text-muted-foreground">
                <th className="px-3 py-2 font-medium">Method</th>
                <th className="px-3 py-2 font-medium">Billing</th>
                <th className="px-3 py-2 font-medium">Support</th>
                <th className="px-3 py-2 font-medium">Headless</th>
                <th className="px-3 py-2 font-medium">Hosted production</th>
                <th className="px-3 py-2 font-medium">Notes</th>
              </tr>
            </thead>
            <tbody>
              {descriptor.authMethods.map((auth, index) => {
                const badge = authSupportBadge(auth.support);
                return (
                  <tr key={`${auth.method}:${auth.billingClass}:${index}`} className="border-b last:border-b-0">
                    <td className="px-3 py-2 font-mono text-xs">{authMethodLabel(auth.method)}</td>
                    <td className="px-3 py-2">{authBillingLabel(auth.billingClass)}</td>
                    <td className="px-3 py-2">
                      <StatusBadge status={auth.support} tone={badge.tone} label={badge.label} />
                    </td>
                    <td className="px-3 py-2">{auth.headlessEligible ? 'Yes' : 'No'}</td>
                    <td className="px-3 py-2">{auth.hostedProductionAllowed ? 'Allowed' : 'Blocked'}</td>
                    <td className="px-3 py-2 text-muted-foreground">{auth.reason ?? '—'}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {docsHref ? (
        <div>
          <a
            href={docsHref}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 text-sm text-primary hover:underline"
          >
            Official runtime documentation
            <ExternalLinkIcon aria-hidden="true" className="size-3.5" />
          </a>
        </div>
      ) : null}
    </Section>
  );
}
