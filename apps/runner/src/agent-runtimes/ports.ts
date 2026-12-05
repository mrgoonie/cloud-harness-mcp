import type {
  CODING_RUNTIME_ADAPTER_API_VERSION,
  ExecutorNetworkProfile,
  RuntimeDescriptor,
  RuntimeHealthProbe,
  RuntimeId
} from '@cloud-harness/contracts';
import type { RuntimeActionManifest } from '../agent-governance/runtime-adapters.js';
import type { AgentRuntimeAdapter } from '../agent-runtime-adapter.js';

export type RuntimeProbeContext = {
  now?: Date;
  workspaceNetworkProfile?: ExecutorNetworkProfile;
};

export type RuntimeCompatibilityCheck =
  | { compatible: true; reason: null }
  | { compatible: false; reason: string };

/**
 * Versioned port implemented by every coding runtime (built-in Pi facades and managed CLIs).
 *
 * Adapters discover native capabilities, probe installation/version compatibility, declare their
 * governance action manifest (brokered vs native actions), and optionally delegate to an existing
 * runner-managed engine session adapter. Adapters never own central authorization policy or write
 * directly to the runner's private database.
 */
export interface CodingRuntimeAdapter {
  readonly adapterApiVersion: typeof CODING_RUNTIME_ADAPTER_API_VERSION;
  readonly runtimeId: RuntimeId;
  /** Returns the current validated descriptor, including health status as of `context.now`. */
  describe(context?: RuntimeProbeContext): Promise<RuntimeDescriptor> | RuntimeDescriptor;
  /** Performs a bounded, side-effect-free health and version compatibility check. */
  probe(context?: RuntimeProbeContext): Promise<RuntimeHealthProbe> | RuntimeHealthProbe;
  /** Governance action manifest declaring brokered proxy operations and native in-process actions. */
  actionManifest(): RuntimeActionManifest;
  /** Validates whether an observed CLI/engine version satisfies this adapter's pinned range. */
  checkVersionCompatibility(installedVersion: string | null): RuntimeCompatibilityCheck;
  /**
   * Optional bridge to the existing runner-side Pi engine session adapter (`pi-coding` / `pi-durable`).
   * Preserves legacy `AgentManager` execution paths without introducing a parallel lifecycle.
   */
  readonly legacyEngineAdapter?: AgentRuntimeAdapter;
}
