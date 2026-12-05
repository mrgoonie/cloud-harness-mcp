import { describe, expect, it } from 'vitest';
import {
  authBillingLabel,
  authSupportBadge,
  controlSupportLabel,
  runtimeCategoryLabel,
  runtimeHealthBadge,
  runtimeNetworkSummary,
  runtimeTraceSummary,
  runtimeVersionSummary,
  safeDocumentationHref,
  sortRuntimes,
  type RuntimeDescriptor
} from './runtime-model';

function makeRuntime(overrides: Partial<RuntimeDescriptor> = {}): RuntimeDescriptor {
  return {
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
    },
    ...overrides
  };
}

describe('runtime-model capability helpers (#681 Scope A)', () => {
  it('derives network boundary, trace coverage, version summary, and all contract auth/control enums from descriptor fields', () => {
    const pi = makeRuntime();
    expect(runtimeCategoryLabel(pi.category)).toBe('Built-in');
    expect(runtimeHealthBadge(pi.health.status)).toEqual({ tone: 'success', label: 'Ready' });
    expect(runtimeNetworkSummary(pi.capabilities).label).toBe('Requires network-none');
    expect(runtimeTraceSummary(pi.capabilities).label).toBe('Full brokered trace');
    expect(runtimeVersionSummary(pi)).toBe('0.85.1 (supported 0.85.1–0.85.1)');
    expect(authBillingLabel('api_billed')).toBe('API billed');
    expect(authBillingLabel('subscription')).toBe('Subscription');
    expect(authBillingLabel('enterprise')).toBe('Enterprise');
    expect(authBillingLabel('unknown')).toBe('Unknown');
    expect(authSupportBadge('supported')).toEqual({ tone: 'success', label: 'Supported' });
    expect(authSupportBadge('requires_authorization')).toEqual({ tone: 'warning', label: 'Requires opt-in' });
    expect(authSupportBadge('experimental')).toEqual({ tone: 'warning', label: 'Experimental' });
    expect(authSupportBadge('unsupported')).toEqual({ tone: 'neutral', label: 'Unsupported' });
    expect(authSupportBadge('unknown')).toEqual({ tone: 'neutral', label: 'Unknown' });
    expect(controlSupportLabel({ support: 'unsupported', reason: 'single turn' })).toBe('Unsupported — single turn');
    expect(controlSupportLabel({ support: 'experimental', reason: 'preview flag' })).toBe('Experimental — preview flag');
    expect(controlSupportLabel({ support: 'requires_authorization' })).toBe('Requires opt-in');
    expect(controlSupportLabel({ support: 'unknown' })).toBe('Unknown');

    const managed = makeRuntime({
      runtimeId: 'synthetic-cli',
      category: 'managed_cli',
      defaultForWorkspace: false,
      capabilities: {
        ...pi.capabilities,
        requiresNetworkNone: false,
        supportsNetworkNone: false,
        requiresVendorEgress: true,
        traceCoverage: 'partial'
      },
      health: { status: 'not_installed', checkedAt: '2026-12-04T12:00:00.000Z', installedVersion: null, compatible: false, reason: 'missing' },
      versionPolicy: { ...pi.versionPolicy, minCliVersion: '1.0.0', maxCliVersion: '1.9.9', resolvedVersion: null }
    });
    expect(runtimeNetworkSummary(managed.capabilities).tone).toBe('warning');
    expect(runtimeTraceSummary(managed.capabilities).tone).toBe('warning');
    expect(runtimeVersionSummary(managed)).toBe('Not installed (supported 1.0.0–1.9.9)');

    const maxOnly = makeRuntime({
      versionPolicy: { ...pi.versionPolicy, minCliVersion: null, maxCliVersion: '2.0.0', resolvedVersion: '1.8.0' },
      health: { ...pi.health, installedVersion: '1.8.0' }
    });
    expect(runtimeVersionSummary(maxOnly)).toBe('1.8.0 (max 2.0.0)');
  });

  it('rejects non-HTTPS documentation URLs and sorts default + ready runtimes first', () => {
    expect(safeDocumentationHref('https://example.com/docs')).toBe('https://example.com/docs');
    expect(safeDocumentationHref('http://example.com/docs')).toBeNull();
    expect(safeDocumentationHref('javascript:alert(1)')).toBeNull();
    expect(safeDocumentationHref(undefined)).toBeNull();

    const sorted = sortRuntimes([
      makeRuntime({ runtimeId: 'z-cli', displayName: 'Zeta', defaultForWorkspace: false, health: { ...makeRuntime().health, status: 'not_installed' } }),
      makeRuntime({ runtimeId: 'a-cli', displayName: 'Alpha', defaultForWorkspace: false, health: { ...makeRuntime().health, status: 'ready' } }),
      makeRuntime({ runtimeId: 'pi-coding', displayName: 'Pi Coding', defaultForWorkspace: true, health: { ...makeRuntime().health, status: 'ready' } })
    ]);
    expect(sorted.map((r) => r.runtimeId)).toEqual(['pi-coding', 'a-cli', 'z-cli']);
  });
});
