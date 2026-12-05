import { createFileRoute } from '@tanstack/react-router';
import { AgentRuntimesPage } from '@/features/agent-runtimes/agent-runtimes-page';
import { warmPageRead } from '@/lib/page-read';
import { noSearch } from '@/lib/search-params';

export const Route = createFileRoute('/settings_/agent-runtimes')({
  staticData: { pageId: 'agent-runtimes' },
  validateSearch: noSearch,
  loader: (match) => warmPageRead('agent-runtimes', match),
  component: AgentRuntimesRoute
});

function AgentRuntimesRoute() {
  return <AgentRuntimesPage />;
}
