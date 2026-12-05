import type { StatusTone } from '@/components/data/status-badge';

/**
 * Capability-driven view model for coding runtimes (`GET /api/v1/agent-runtimes`).
 *
 * Strictly runtime-agnostic: every label, badge, network warning, version bound,
 * and authentication posture is derived solely from `RuntimeDescriptor` capabilities
 * reported by the runner — never from hardcoded runtime names.
 */

export type RuntimeCategory = 'builtin' | 'managed_cli' | 'remote_provider';
export type RuntimeHealthStatus =
  | 'ready'
  | 'degraded'
  | 'not_installed'
  | 'incompatible_version'
  | 'auth_required'
  | 'unavailable';

export type RuntimeCapabilitySupport =
  | 'supported'
  | 'unsupported'
  | 'requires_authorization'
  | 'experimental'
  | 'unknown';

export type RuntimeAuthSupport = RuntimeCapabilitySupport;

export type RuntimeBillingClass = 'api_billed' | 'subscription' | 'enterprise' | 'unknown';

export type RuntimeControlCapability = {
  support: RuntimeCapabilitySupport;
  reason?: string | undefined;
};

export type RuntimeAuthCapability = {
  method: string;
  billingClass: RuntimeBillingClass;
  support: RuntimeCapabilitySupport;
  headlessEligible: boolean;
  hostedProductionAllowed: boolean;
  reason?: string | undefined;
};

export type RuntimeDescriptor = {
  runtimeId: string;
  displayName: string;
  vendor: string;
  category: RuntimeCategory;
  adapterApiVersion: number;
  defaultForWorkspace: boolean;
  capabilities: {
    sessionPersisted: boolean;
    sessionContinuable: boolean;
    runResumable: boolean;
    attemptRecoverable: boolean;
    streamingEvents: boolean;
    structuredJsonOutput: boolean;
    steering: RuntimeControlCapability;
    followUp: RuntimeControlCapability;
    cancellation: RuntimeControlCapability;
    nativeToolExecution: boolean;
    permissionPresets: string[];
    requiresVendorEgress: boolean;
    requiresNetworkNone: boolean;
    supportsNetworkNone: boolean;
    traceCoverage: 'full' | 'partial';
  };
  authMethods: RuntimeAuthCapability[];
  versionPolicy: {
    adapterApiVersion: number;
    minCliVersion: string | null;
    maxCliVersion: string | null;
    desiredVersion: string | null;
    resolvedVersion: string | null;
    lastKnownGoodVersion: string | null;
    provenanceVerified: boolean;
  };
  health: {
    status: RuntimeHealthStatus;
    checkedAt: string;
    installedVersion: string | null;
    compatible: boolean;
    reason: string | null;
  };
  documentationUrl?: string | undefined;
};

export type AgentRuntimesListData = {
  defaultRuntimeId: string;
  runtimes: RuntimeDescriptor[];
};

const CATEGORY_LABELS: Record<RuntimeCategory, string> = {
  builtin: 'Built-in',
  managed_cli: 'Managed CLI',
  remote_provider: 'Remote provider'
};

export function runtimeCategoryLabel(category: RuntimeCategory): string {
  return CATEGORY_LABELS[category] ?? category;
}

const HEALTH_TONES: Record<RuntimeHealthStatus, StatusTone> = {
  ready: 'success',
  degraded: 'warning',
  auth_required: 'warning',
  not_installed: 'neutral',
  unavailable: 'neutral',
  incompatible_version: 'danger'
};

const HEALTH_LABELS: Record<RuntimeHealthStatus, string> = {
  ready: 'Ready',
  degraded: 'Degraded',
  auth_required: 'Auth required',
  not_installed: 'Not installed',
  unavailable: 'Unavailable',
  incompatible_version: 'Incompatible version'
};

export function runtimeHealthBadge(status: RuntimeHealthStatus): { tone: StatusTone; label: string } {
  return {
    tone: HEALTH_TONES[status] ?? 'neutral',
    label: HEALTH_LABELS[status] ?? status
  };
}

export function runtimeNetworkSummary(capabilities: RuntimeDescriptor['capabilities']): { label: string; detail: string; tone: StatusTone } {
  if (capabilities.requiresNetworkNone) {
    return {
      label: 'Requires network-none',
      detail: 'Isolated executor with no direct internet egress; model traffic routes exclusively through the gateway.',
      tone: 'success'
    };
  }
  if (capabilities.requiresVendorEgress) {
    return {
      label: 'Requires vendor egress',
      detail: 'Cannot run in network-none workspaces; requires dependency-access egress to reach vendor endpoints.',
      tone: 'warning'
    };
  }
  if (capabilities.supportsNetworkNone) {
    return {
      label: 'Supports network-none',
      detail: 'Compatible with isolated network-none workspaces as well as dependency-access workspaces.',
      tone: 'info'
    };
  }
  return {
    label: 'Custom network requirements',
    detail: 'Check runtime policy before selecting on isolated workspaces.',
    tone: 'neutral'
  };
}

export function runtimeTraceSummary(capabilities: RuntimeDescriptor['capabilities']): { label: string; detail: string; tone: StatusTone } {
  if (capabilities.traceCoverage === 'full') {
    return {
      label: 'Full brokered trace',
      detail: 'Every tool action and model request is mediated and recorded by the harness.',
      tone: 'success'
    };
  }
  return {
    label: 'Partial trace coverage',
    detail: 'Native runtime tool calls execute inside the runtime process; only emitted structured events and boundaries are traced.',
    tone: 'warning'
  };
}

export function runtimeVersionSummary(descriptor: RuntimeDescriptor): string {
  const { health, versionPolicy } = descriptor;
  const installed = health.installedVersion ?? versionPolicy.resolvedVersion;
  const bounds = versionPolicy.minCliVersion && versionPolicy.maxCliVersion
    ? ` (supported ${versionPolicy.minCliVersion}–${versionPolicy.maxCliVersion})`
    : versionPolicy.minCliVersion
      ? ` (min ${versionPolicy.minCliVersion})`
      : versionPolicy.maxCliVersion
        ? ` (max ${versionPolicy.maxCliVersion})`
        : '';
  if (!installed) return `Not installed${bounds}`;
  return `${installed}${bounds}`;
}

const CAPABILITY_SUPPORT_TONE: Record<RuntimeCapabilitySupport, StatusTone> = {
  supported: 'success',
  requires_authorization: 'warning',
  experimental: 'warning',
  unsupported: 'neutral',
  unknown: 'neutral'
};

const CAPABILITY_SUPPORT_LABEL: Record<RuntimeCapabilitySupport, string> = {
  supported: 'Supported',
  requires_authorization: 'Requires opt-in',
  experimental: 'Experimental',
  unsupported: 'Unsupported',
  unknown: 'Unknown'
};

export function controlSupportLabel(control: RuntimeControlCapability): string {
  const base = CAPABILITY_SUPPORT_LABEL[control.support] ?? control.support;
  return control.reason ? `${base} — ${control.reason}` : base;
}

export function authSupportBadge(support: RuntimeCapabilitySupport): { tone: StatusTone; label: string } {
  return {
    tone: CAPABILITY_SUPPORT_TONE[support] ?? 'neutral',
    label: CAPABILITY_SUPPORT_LABEL[support] ?? support
  };
}

const BILLING_LABELS: Record<RuntimeBillingClass, string> = {
  api_billed: 'API billed',
  subscription: 'Subscription',
  enterprise: 'Enterprise',
  unknown: 'Unknown'
};

export function authBillingLabel(billingClass: RuntimeBillingClass): string {
  return BILLING_LABELS[billingClass] ?? billingClass;
}

export function authMethodLabel(method: string): string {
  return method.replaceAll('_', ' ');
}

/** Only allow HTTPS documentation links to reach an anchor `href`. */
export function safeDocumentationHref(url: string | undefined): string | null {
  if (!url) return null;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' ? parsed.toString() : null;
  } catch {
    return null;
  }
}

/** Deterministic sort: workspace default first, then ready/degraded, then alphabetical display name. */
export function sortRuntimes(runtimes: readonly RuntimeDescriptor[]): RuntimeDescriptor[] {
  const healthRank = (status: RuntimeHealthStatus): number => {
    if (status === 'ready') return 0;
    if (status === 'degraded') return 1;
    if (status === 'auth_required') return 2;
    if (status === 'not_installed') return 3;
    if (status === 'unavailable') return 4;
    return 5;
  };
  return [...runtimes].sort((a, b) => {
    if (a.defaultForWorkspace !== b.defaultForWorkspace) return a.defaultForWorkspace ? -1 : 1;
    const rankDiff = healthRank(a.health.status) - healthRank(b.health.status);
    if (rankDiff !== 0) return rankDiff;
    return a.displayName.localeCompare(b.displayName);
  });
}
