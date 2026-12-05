import {
  CODING_RUNTIME_ADAPTER_API_VERSION,
  RuntimeDescriptorSchema,
  RuntimeHealthProbeSchema,
  type RuntimeAuthMethodKind,
  type RuntimeDescriptor,
  type RuntimeHealthProbe,
  type RuntimePermissionPreset
} from '@cloud-harness/contracts';
import type { RuntimeActionManifest } from '../../agent-governance/runtime-adapters.js';
import { CODEX_CLI_MANIFEST } from '../managed-manifests.js';
import type {
  ManagedCliAuthInjection,
  ManagedCliLaunchRequest,
  ManagedCliLaunchSpec,
  ManagedCliSessionAdapter,
  NormalizedCliEvent
} from '../managed-cli-runner.js';
import { checkSemverCompatibility } from '../managed-runtime-installer.js';
import type { RuntimeProbeContext } from '../ports.js';

const SANDBOX_BY_PRESET: Readonly<Record<RuntimePermissionPreset, string>> = {
  'review-only': 'read-only',
  'workspace-write': 'workspace-write',
  'privileged-with-approval': 'workspace-write'
};

const CODEX_ACTION_MANIFEST: RuntimeActionManifest = Object.freeze({
  runtimeId: 'codex-cli',
  brokered: Object.freeze([]),
  native: Object.freeze(['file_read', 'file_write', 'shell', 'search'])
});

function safeParseJson(line: string): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(line);
    return value !== null && typeof value === 'object' && !Array.isArray(value)
      ? value as Record<string, unknown>
      : null;
  } catch {
    return null;
  }
}

function asNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : undefined;
}

/**
 * Official OpenAI Codex CLI (`codex`) managed runtime adapter (#397, ADR 0011).
 *
 * Uses documented non-interactive headless mode:
 * `codex exec --json --sandbox <read-only|workspace-write> -` (prompt passed via stdin).
 * Never passes `--yolo` or `--dangerously-bypass-approvals-and-sandbox`.
 */
export function createCodexCliAdapter(options?: {
  binaryPath?: string;
  installedVersion?: string | null;
  desiredVersion?: string | null;
  lastKnownGoodVersion?: string | null;
  provenanceVerified?: boolean;
}): ManagedCliSessionAdapter {
  const binaryPath = options?.binaryPath ?? CODEX_CLI_MANIFEST.binaryName;
  const installedVersion = options?.installedVersion ?? null;
  const { minCliVersion, maxCliVersion } = CODEX_CLI_MANIFEST.versionBounds;

  const probe = (context?: RuntimeProbeContext): RuntimeHealthProbe => {
    const checkedAt = (context?.now ?? new Date()).toISOString();
    if (!installedVersion) {
      return RuntimeHealthProbeSchema.parse({
        status: 'not_installed',
        checkedAt,
        installedVersion: null,
        compatible: false,
        reason: 'OpenAI Codex CLI binary is not installed on this runner'
      });
    }
    const compat = checkSemverCompatibility(installedVersion, minCliVersion, maxCliVersion);
    return RuntimeHealthProbeSchema.parse({
      status: compat.compatible ? 'ready' : 'incompatible_version',
      checkedAt,
      installedVersion,
      compatible: compat.compatible,
      reason: compat.reason
    });
  };

  return {
    adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
    runtimeId: CODEX_CLI_MANIFEST.runtimeId,
    binaryPath,
    actionManifest: () => CODEX_ACTION_MANIFEST,
    checkVersionCompatibility: (version) => checkSemverCompatibility(version, minCliVersion, maxCliVersion),
    probe,
    describe(context): RuntimeDescriptor {
      return RuntimeDescriptorSchema.parse({
        runtimeId: CODEX_CLI_MANIFEST.runtimeId,
        displayName: CODEX_CLI_MANIFEST.displayName,
        vendor: CODEX_CLI_MANIFEST.vendor,
        category: 'managed_cli',
        adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
        defaultForWorkspace: false,
        capabilities: CODEX_CLI_MANIFEST.capabilities,
        authMethods: [...CODEX_CLI_MANIFEST.authMethods],
        versionPolicy: {
          adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
          minCliVersion,
          maxCliVersion,
          desiredVersion: options?.desiredVersion ?? installedVersion,
          resolvedVersion: installedVersion,
          lastKnownGoodVersion: options?.lastKnownGoodVersion ?? installedVersion,
          provenanceVerified: options?.provenanceVerified ?? false
        },
        health: probe(context),
        documentationUrl: CODEX_CLI_MANIFEST.documentationUrl
      });
    },
    authInjectionFor(method: RuntimeAuthMethodKind): ManagedCliAuthInjection | null {
      const envVar = CODEX_CLI_MANIFEST.authEnvVarByMethod[method];
      return envVar ? { kind: 'env', envVar } : null;
    },
    buildLaunchSpec(request: ManagedCliLaunchRequest): ManagedCliLaunchSpec {
      const argv: string[] = ['exec'];
      if (request.resumeSessionId) {
        argv.push('resume', request.resumeSessionId);
      }
      argv.push('--json', '--sandbox', SANDBOX_BY_PRESET[request.permissionPreset]);
      if (request.model) argv.push('--model', request.model);
      argv.push('-');
      return {
        binary: binaryPath,
        argv,
        stdinPayload: request.prompt,
        extraEnv: {
          CODEX_DISABLE_TELEMETRY: '1'
        }
      };
    },
    parseStdoutLine(line: string): NormalizedCliEvent | null {
      const parsed = safeParseJson(line);
      if (!parsed) return null;
      const type = typeof parsed.type === 'string' ? parsed.type : '';

      if (type === 'thread.started') {
        const threadId = typeof parsed.thread_id === 'string' && parsed.thread_id.length > 0
          ? parsed.thread_id
          : undefined;
        return {
          type: 'lifecycle',
          payload: { runtimeEvent: 'thread.started' },
          nativeSessionId: threadId
        };
      }
      if (type === 'turn.started') {
        return { type: 'lifecycle', payload: { runtimeEvent: 'turn.started' } };
      }
      if (type === 'turn.completed') {
        const usageObj = parsed.usage && typeof parsed.usage === 'object'
          ? parsed.usage as Record<string, unknown>
          : undefined;
        const inputTokens = asNumber(usageObj?.input_tokens);
        const outputTokens = asNumber(usageObj?.output_tokens);
        const cacheReadTokens = asNumber(usageObj?.cached_input_tokens);
        return {
          type: 'lifecycle',
          payload: { runtimeEvent: 'turn.completed' },
          usage: usageObj ? {
            inputTokens,
            outputTokens,
            cacheReadTokens,
            totalTokens: inputTokens !== undefined && outputTokens !== undefined ? inputTokens + outputTokens : undefined,
            costUsd: null
          } : undefined,
          terminalStatus: 'SUCCEEDED'
        };
      }
      if (type === 'turn.failed' || type === 'error') {
        return {
          type: type === 'turn.failed' ? 'lifecycle' : 'notice',
          payload: { runtimeEvent: type, message: typeof parsed.message === 'string' ? parsed.message : 'codex error' },
          ...(type === 'turn.failed' ? { terminalStatus: 'FAILED' as const } : {})
        };
      }
      if (type === 'item.started' || type === 'item.completed') {
        const item = parsed.item && typeof parsed.item === 'object'
          ? parsed.item as Record<string, unknown>
          : {};
        const itemType = typeof item.type === 'string' ? item.type : 'unknown';
        if (itemType === 'agent_message') {
          const text = typeof item.text === 'string' ? item.text : '';
          return {
            type: 'text_delta',
            payload: { runtimeEvent: type, itemType, text },
            responseText: text || undefined
          };
        }
        return {
          type: 'tool',
          payload: {
            runtimeEvent: type,
            itemType,
            phase: type === 'item.started' ? 'start' : 'end',
            toolName: typeof item.command === 'string' ? 'shell' : itemType
          }
        };
      }
      return {
        type: 'unknown',
        payload: { runtimeEvent: type || 'unknown' }
      };
    }
  };
}
