import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type * as ApiClientModule from '@/lib/api-client';
import { AgentRuntimesPage } from './agent-runtimes-page';
import type { AgentRuntimesListData, RuntimeDescriptor } from './runtime-model';

const api = vi.hoisted(() => ({ get: vi.fn(), request: vi.fn() }));
vi.mock('@/lib/api-client', async (importOriginal) => ({
  ...await importOriginal<typeof ApiClientModule>(),
  apiClient: api
}));

const PI_RUNTIME: RuntimeDescriptor = {
  runtimeId: 'pi-coding',
  displayName: 'Pi Coding Engine',
  vendor: 'Cloud Harness',
  category: 'builtin',
  adapterApiVersion: 1,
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
    permissionPresets: ['review-only', 'workspace-write'],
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
    adapterApiVersion: 1,
    minCliVersion: '0.85.1',
    maxCliVersion: '0.85.1',
    desiredVersion: '0.85.1',
    resolvedVersion: '0.85.1',
    lastKnownGoodVersion: '0.85.1',
    provenanceVerified: true
  },
  health: {
    status: 'ready',
    checkedAt: '2026-12-04T12:00:00.000Z',
    installedVersion: '0.85.1',
    compatible: true,
    reason: null
  }
};

const SYNTHETIC_CLI_RUNTIME: RuntimeDescriptor = {
  runtimeId: 'synthetic-fourth-cli',
  displayName: 'Synthetic 4th CLI',
  vendor: 'Example Vendor',
  category: 'managed_cli',
  adapterApiVersion: 1,
  defaultForWorkspace: false,
  capabilities: {
    sessionPersisted: true,
    sessionContinuable: true,
    runResumable: false,
    attemptRecoverable: false,
    streamingEvents: true,
    structuredJsonOutput: true,
    steering: { support: 'experimental', reason: 'requires preview flag' },
    followUp: { support: 'supported' },
    cancellation: { support: 'supported' },
    nativeToolExecution: true,
    permissionPresets: ['review-only', 'workspace-write'],
    requiresVendorEgress: true,
    requiresNetworkNone: false,
    supportsNetworkNone: false,
    traceCoverage: 'partial'
  },
  authMethods: [
    {
      method: 'api_key',
      billingClass: 'api_billed',
      support: 'supported',
      headlessEligible: true,
      hostedProductionAllowed: true
    },
    {
      method: 'cloud_adc',
      billingClass: 'enterprise',
      support: 'supported',
      headlessEligible: true,
      hostedProductionAllowed: true,
      reason: 'Headless enterprise ADC file'
    },
    {
      method: 'cloud_adc',
      billingClass: 'unknown',
      support: 'unknown',
      headlessEligible: false,
      hostedProductionAllowed: false
    },
    {
      method: 'cli_interactive_login',
      billingClass: 'subscription',
      support: 'unsupported',
      headlessEligible: false,
      hostedProductionAllowed: false,
      reason: 'Interactive browser login is not supported in remote headless mode.'
    }
  ],
  versionPolicy: {
    adapterApiVersion: 1,
    minCliVersion: '1.0.0',
    maxCliVersion: '1.9.9',
    desiredVersion: '1.5.0',
    resolvedVersion: '1.5.0',
    lastKnownGoodVersion: '1.4.0',
    provenanceVerified: false
  },
  health: {
    status: 'ready',
    checkedAt: '2026-12-04T12:00:00.000Z',
    installedVersion: '1.5.0',
    compatible: true,
    reason: null
  },
  documentationUrl: 'https://vendor.example.com/cli/headless'
};

function renderPage(payload: AgentRuntimesListData) {
  api.get.mockResolvedValue({ data: payload });
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <AgentRuntimesPage />
    </QueryClientProvider>
  );
  return { user: userEvent.setup() };
}

beforeEach(() => {
  api.get.mockReset();
});

describe('AgentRuntimesPage (#681 Scope A)', () => {
  it('renders built-in and arbitrary managed CLI runtimes strictly from RuntimeDescriptor capabilities and filters by category', async () => {
    const { user } = renderPage({
      defaultRuntimeId: 'pi-coding',
      runtimes: [SYNTHETIC_CLI_RUNTIME, PI_RUNTIME]
    });

    const piCard = await screen.findByRole('region', { name: 'Pi Coding Engine' });
    expect(piCard).toHaveTextContent('Requires network-none');
    expect(piCard).toHaveTextContent('Full brokered trace');
    expect(piCard).toHaveTextContent('Provenance verified');
    expect(piCard).toHaveTextContent('Attempt recovery');

    const cliCard = screen.getByRole('region', { name: 'Synthetic 4th CLI' });
    expect(cliCard).toHaveTextContent('Requires vendor egress');
    expect(cliCard).toHaveTextContent('Partial trace coverage');
    expect(cliCard).toHaveTextContent('Experimental — requires preview flag');
    expect(cliCard).toHaveTextContent('Enterprise');
    expect(cliCard).toHaveTextContent('Unknown');
    expect(cliCard).toHaveTextContent('Interactive browser login is not supported in remote headless mode.');
    expect(cliCard.querySelector('a[href="https://vendor.example.com/cli/headless"]')).not.toBeNull();

    // Filter to Managed CLIs only
    await user.click(screen.getByRole('button', { name: 'Managed CLIs' }));
    expect(screen.queryByRole('region', { name: 'Pi Coding Engine' })).toBeNull();
    expect(screen.getByRole('region', { name: 'Synthetic 4th CLI' })).toBeVisible();

    // Filter to Remote providers -> honest empty state + reset button
    await user.click(screen.getByRole('button', { name: 'Remote providers' }));
    expect(screen.getByText('No runtimes match this category')).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Show all runtimes' }));
    expect(screen.getByRole('region', { name: 'Pi Coding Engine' })).toBeVisible();
  });
});
