import {
  CODING_RUNTIME_ADAPTER_API_VERSION,
  RuntimeDescriptorSchema,
  RuntimeHealthProbeSchema,
  type RuntimeDescriptor,
  type RuntimeHealthProbe
} from '@cloud-harness/contracts';
import { PI_RUNTIME_MANIFEST, type RuntimeActionManifest } from '../agent-governance/runtime-adapters.js';
import { piCodingAdapter, type AgentRuntimeAdapter } from '../agent-runtime-adapter.js';
import type { CodingRuntimeAdapter, RuntimeCompatibilityCheck, RuntimeProbeContext } from './ports.js';

export const PINNED_PI_CODING_VERSION = '1.7.0';
export const PINNED_PI_DURABLE_VERSION = '1.3.0';

function checkExactPinnedVersion(installedVersion: string | null, pinnedVersion: string): RuntimeCompatibilityCheck {
  if (!installedVersion) {
    return { compatible: false, reason: `engine version is unknown; expected pinned ${pinnedVersion}` };
  }
  if (installedVersion !== pinnedVersion) {
    return { compatible: false, reason: `installed version ${installedVersion} does not match pinned ${pinnedVersion}` };
  }
  return { compatible: true, reason: null };
}

/**
 * Capability-driven facade around the default `pi-coding` engine (`apps/runner/src/agent-runtime-adapter.ts`).
 * Preserves existing `agent_spawn` defaults, `network-none` isolation, and full proxy mediation.
 * `sessionPersistenceEnabled` defaults to `false` to mirror `AGENT_SESSION_PERSISTENCE_ENABLED`.
 */
export function createPiCodingRuntimeAdapter(options?: {
  version?: string;
  sessionPersistenceEnabled?: boolean;
  legacyAdapter?: AgentRuntimeAdapter;
}): CodingRuntimeAdapter {
  const version = options?.version ?? PINNED_PI_CODING_VERSION;
  const sessionPersistenceEnabled = options?.sessionPersistenceEnabled ?? false;
  const legacyEngineAdapter = options?.legacyAdapter ?? piCodingAdapter;
  const manifest: RuntimeActionManifest = Object.freeze({
    ...PI_RUNTIME_MANIFEST,
    runtimeId: 'pi-coding'
  });

  const buildProbe = (context?: RuntimeProbeContext): RuntimeHealthProbe =>
    RuntimeHealthProbeSchema.parse({
      status: 'ready',
      checkedAt: (context?.now ?? new Date()).toISOString(),
      installedVersion: version,
      compatible: true,
      reason: null
    });

  return {
    adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
    runtimeId: 'pi-coding',
    legacyEngineAdapter,
    actionManifest: () => manifest,
    checkVersionCompatibility: (installedVersion) => checkExactPinnedVersion(installedVersion, version),
    probe: (context) => buildProbe(context),
    describe(context): RuntimeDescriptor {
      return RuntimeDescriptorSchema.parse({
        runtimeId: 'pi-coding',
        displayName: 'Pi Coding Agent',
        vendor: 'Cloud Harness (Pi)',
        category: 'builtin',
        adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
        defaultForWorkspace: true,
        capabilities: {
          sessionPersisted: sessionPersistenceEnabled,
          sessionContinuable: sessionPersistenceEnabled,
          runResumable: false,
          attemptRecoverable: false,
          streamingEvents: true,
          structuredJsonOutput: true,
          steering: { support: 'supported' },
          followUp: { support: 'supported' },
          cancellation: { support: 'supported' },
          nativeToolExecution: false,
          permissionPresets: ['review-only', 'workspace-write', 'privileged-with-approval'],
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
          minCliVersion: version,
          maxCliVersion: version,
          desiredVersion: version,
          resolvedVersion: version,
          lastKnownGoodVersion: version,
          provenanceVerified: true
        },
        health: buildProbe(context)
      });
    }
  };
}

/**
 * Capability-driven facade around the opt-in `pi-durable` engine (ADR 0010).
 * Reports `runResumable: true` and reflects whether `AGENT_DURABLE_RUNTIME_ENABLED` is on.
 */
export function createPiDurableRuntimeAdapter(options?: {
  enabled: boolean;
  version?: string;
  legacyAdapter?: AgentRuntimeAdapter;
}): CodingRuntimeAdapter {
  const enabled = options?.enabled ?? false;
  const version = options?.version ?? PINNED_PI_DURABLE_VERSION;
  const legacyEngineAdapter = options?.legacyAdapter;
  const manifest: RuntimeActionManifest = Object.freeze({
    ...PI_RUNTIME_MANIFEST,
    runtimeId: 'pi-durable'
  });

  const buildProbe = (context?: RuntimeProbeContext): RuntimeHealthProbe =>
    RuntimeHealthProbeSchema.parse({
      status: enabled ? 'ready' : 'unavailable',
      checkedAt: (context?.now ?? new Date()).toISOString(),
      installedVersion: version,
      compatible: true,
      reason: enabled ? null : 'pi-durable requires AGENT_DURABLE_RUNTIME_ENABLED=true on this runner'
    });

  return {
    adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
    runtimeId: 'pi-durable',
    ...(legacyEngineAdapter ? { legacyEngineAdapter } : {}),
    actionManifest: () => manifest,
    checkVersionCompatibility: (installedVersion) => checkExactPinnedVersion(installedVersion, version),
    probe: (context) => buildProbe(context),
    describe(context): RuntimeDescriptor {
      return RuntimeDescriptorSchema.parse({
        runtimeId: 'pi-durable',
        displayName: 'Pi Durable Agent',
        vendor: 'Cloud Harness (Pi)',
        category: 'builtin',
        adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
        defaultForWorkspace: false,
        capabilities: {
          sessionPersisted: true,
          sessionContinuable: true,
          runResumable: true,
          attemptRecoverable: false,
          streamingEvents: true,
          structuredJsonOutput: true,
          steering: { support: 'supported' },
          followUp: { support: 'supported' },
          cancellation: { support: 'supported' },
          nativeToolExecution: false,
          permissionPresets: ['review-only', 'workspace-write', 'privileged-with-approval'],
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
          minCliVersion: version,
          maxCliVersion: version,
          desiredVersion: version,
          resolvedVersion: version,
          lastKnownGoodVersion: version,
          provenanceVerified: true
        },
        health: buildProbe(context)
      });
    }
  };
}
