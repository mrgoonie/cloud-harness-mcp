import {
  AgentRuntimesListDataSchema,
  CODING_RUNTIME_ADAPTER_API_VERSION,
  HarnessError,
  RuntimeDescriptorSchema,
  RuntimeIdSchema,
  type AgentRuntimesListData,
  type ExecutorNetworkProfile,
  type RuntimeDescriptor,
  type RuntimeId
} from '@cloud-harness/contracts';
import { conformRuntime, type RuntimeConformance } from '../agent-governance/runtime-adapters.js';
import type { CodingRuntimeAdapter, RuntimeProbeContext } from './ports.js';

export const DEFAULT_CODING_RUNTIME_ID: RuntimeId = 'pi-coding';

export type NetworkCompatibilityResult =
  | { allowed: true; reason: null }
  | { allowed: false; code: 'NETWORK_PROFILE_INCOMPATIBLE'; reason: string };

/**
 * Capability-driven registry of coding agent runtimes (#416, ADR 0011).
 *
 * Shared control-plane code queries descriptors and capabilities through this registry rather
 * than branching on specific runtime names. Unknown runtimes, duplicate IDs, and incompatible
 * adapter API versions fail closed.
 */
export class RuntimeRegistry {
  private readonly adapters = new Map<RuntimeId, CodingRuntimeAdapter>();
  private readonly defaultId: RuntimeId;

  constructor(options?: { defaultRuntimeId?: RuntimeId; adapters?: readonly CodingRuntimeAdapter[] }) {
    this.defaultId = RuntimeIdSchema.parse(options?.defaultRuntimeId ?? DEFAULT_CODING_RUNTIME_ID);
    for (const adapter of options?.adapters ?? []) {
      this.register(adapter);
    }
  }

  register(adapter: CodingRuntimeAdapter): void {
    const runtimeId = RuntimeIdSchema.parse(adapter.runtimeId);
    if (adapter.adapterApiVersion !== CODING_RUNTIME_ADAPTER_API_VERSION) {
      throw new HarnessError(
        'INVALID_INPUT',
        `runtime adapter ${runtimeId} targets unsupported adapterApiVersion ${String(adapter.adapterApiVersion)}`,
        400,
        false
      );
    }
    if (this.adapters.has(runtimeId)) {
      throw new HarnessError('CONFLICT', `runtime adapter ${runtimeId} is already registered`, 409, false);
    }
    this.adapters.set(runtimeId, adapter);
  }

  has(runtimeId: string): boolean {
    const parsed = RuntimeIdSchema.safeParse(runtimeId);
    return parsed.success && this.adapters.has(parsed.data);
  }

  get(runtimeId: string): CodingRuntimeAdapter | undefined {
    const parsed = RuntimeIdSchema.safeParse(runtimeId);
    if (!parsed.success) return undefined;
    return this.adapters.get(parsed.data);
  }

  require(runtimeId: string): CodingRuntimeAdapter {
    const parsed = RuntimeIdSchema.safeParse(runtimeId);
    if (!parsed.success) {
      throw new HarnessError('INVALID_INPUT', `invalid runtime identifier: ${runtimeId}`, 400, false);
    }
    const adapter = this.adapters.get(parsed.data);
    if (!adapter) {
      throw new HarnessError('NOT_SUPPORTED', `agent runtime "${parsed.data}" is not registered on this runner`, 400, false);
    }
    return adapter;
  }

  defaultRuntimeId(): RuntimeId {
    return this.defaultId;
  }

  registeredIds(): RuntimeId[] {
    return [...this.adapters.keys()];
  }

  async describe(runtimeId: string, context?: RuntimeProbeContext): Promise<RuntimeDescriptor> {
    const adapter = this.require(runtimeId);
    const descriptor = RuntimeDescriptorSchema.parse(await adapter.describe(context));
    if (descriptor.runtimeId !== adapter.runtimeId) {
      throw new HarnessError(
        'INTERNAL_ERROR',
        `runtime adapter ${adapter.runtimeId} returned mismatched descriptor id ${descriptor.runtimeId}`,
        500,
        false
      );
    }
    return descriptor;
  }

  async list(context?: RuntimeProbeContext): Promise<AgentRuntimesListData> {
    const runtimes: RuntimeDescriptor[] = [];
    for (const runtimeId of this.adapters.keys()) {
      runtimes.push(await this.describe(runtimeId, context));
    }
    return AgentRuntimesListDataSchema.parse({
      defaultRuntimeId: this.defaultId,
      runtimes
    });
  }

  checkActionConformance(runtimeId: string, requestedOperations: readonly string[]): RuntimeConformance {
    const adapter = this.require(runtimeId);
    return conformRuntime(adapter.actionManifest(), requestedOperations);
  }

  /**
   * Fail-closed network policy check: a runtime that requires direct vendor egress cannot silently
   * downgrade or bypass a `network-none` workspace, and a runtime that requires `network-none`
   * isolation keeps that boundary explicit.
   */
  async checkNetworkCompatibility(
    runtimeId: string,
    workspaceNetworkProfile: ExecutorNetworkProfile,
    context?: RuntimeProbeContext
  ): Promise<NetworkCompatibilityResult> {
    const descriptor = await this.describe(runtimeId, context);
    if (workspaceNetworkProfile === 'network-none' && !descriptor.capabilities.supportsNetworkNone) {
      return {
        allowed: false,
        code: 'NETWORK_PROFILE_INCOMPATIBLE',
        reason: `runtime "${descriptor.runtimeId}" requires direct vendor egress and cannot run in a network-none workspace`
      };
    }
    return { allowed: true, reason: null };
  }
}
