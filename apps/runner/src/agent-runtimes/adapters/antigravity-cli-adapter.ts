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
import { ANTIGRAVITY_CLI_MANIFEST } from '../managed-manifests.js';
import type {
  ManagedCliAuthInjection,
  ManagedCliLaunchRequest,
  ManagedCliLaunchSpec,
  ManagedCliSessionAdapter,
  NormalizedCliEvent
} from '../managed-cli-runner.js';
import { checkSemverCompatibility } from '../managed-runtime-installer.js';
import type { RuntimeProbeContext } from '../ports.js';

const MODE_BY_PRESET: Readonly<Record<RuntimePermissionPreset, string>> = {
  'review-only': 'default',
  'workspace-write': 'auto',
  'privileged-with-approval': 'default'
};

const ANTIGRAVITY_ACTION_MANIFEST: RuntimeActionManifest = Object.freeze({
  runtimeId: 'antigravity-cli',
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

function mapAntigravityTerminalStatus(status: unknown): 'SUCCEEDED' | 'FAILED' | 'CANCELLED' | 'TIMED_OUT' {
  if (status === 'SUCCESS') return 'SUCCEEDED';
  if (status === 'TIMEOUT' || status === 'TIMED_OUT') return 'TIMED_OUT';
  if (status === 'CANCELED' || status === 'CANCELLED' || status === 'INTERRUPTED') return 'CANCELLED';
  return 'FAILED';
}

/**
 * Official Google Antigravity CLI (`agy`) managed runtime adapter (#748, ADR 0011).
 *
 * Uses documented non-interactive headless mode (`https://antigravity.google/docs/cli/headless/`):
 * `agy -p --output-format stream-json --sandbox --mode <default|auto> --print-timeout <Ns> -- <prompt>`
 * Never passes `--dangerously-skip-permissions`.
 *
 * Supports `api_key` (`GEMINI_API_KEY`) and headless enterprise `cloud_adc` (written to an
 * ephemeral `0600` file inside the `0700` home and exposed via `GOOGLE_APPLICATION_CREDENTIALS`).
 * Consumer Google interactive sign-in remains `unsupported` in remote headless mode.
 */
export function createAntigravityCliAdapter(options?: {
  binaryPath?: string;
  installedVersion?: string | null;
  desiredVersion?: string | null;
  lastKnownGoodVersion?: string | null;
  provenanceVerified?: boolean;
}): ManagedCliSessionAdapter {
  const binaryPath = options?.binaryPath ?? ANTIGRAVITY_CLI_MANIFEST.binaryName;
  const installedVersion = options?.installedVersion ?? null;
  const { minCliVersion, maxCliVersion } = ANTIGRAVITY_CLI_MANIFEST.versionBounds;

  const probe = (context?: RuntimeProbeContext): RuntimeHealthProbe => {
    const checkedAt = (context?.now ?? new Date()).toISOString();
    if (!installedVersion) {
      return RuntimeHealthProbeSchema.parse({
        status: 'not_installed',
        checkedAt,
        installedVersion: null,
        compatible: false,
        reason: 'Google Antigravity CLI (agy) binary is not installed on this runner'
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
    runtimeId: ANTIGRAVITY_CLI_MANIFEST.runtimeId,
    binaryPath,
    actionManifest: () => ANTIGRAVITY_ACTION_MANIFEST,
    checkVersionCompatibility: (version) => checkSemverCompatibility(version, minCliVersion, maxCliVersion),
    probe,
    describe(context): RuntimeDescriptor {
      return RuntimeDescriptorSchema.parse({
        runtimeId: ANTIGRAVITY_CLI_MANIFEST.runtimeId,
        displayName: ANTIGRAVITY_CLI_MANIFEST.displayName,
        vendor: ANTIGRAVITY_CLI_MANIFEST.vendor,
        category: 'managed_cli',
        adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
        defaultForWorkspace: false,
        capabilities: ANTIGRAVITY_CLI_MANIFEST.capabilities,
        authMethods: [...ANTIGRAVITY_CLI_MANIFEST.authMethods],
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
        documentationUrl: ANTIGRAVITY_CLI_MANIFEST.documentationUrl
      });
    },
    authInjectionFor(method: RuntimeAuthMethodKind): ManagedCliAuthInjection | null {
      if (method === 'api_key') {
        return { kind: 'env', envVar: 'GEMINI_API_KEY' };
      }
      if (method === 'cloud_adc') {
        return {
          kind: 'file_env',
          envVar: 'GOOGLE_APPLICATION_CREDENTIALS',
          fileName: 'application_default_credentials.json'
        };
      }
      return null;
    },
    buildLaunchSpec(request: ManagedCliLaunchRequest): ManagedCliLaunchSpec {
      const timeoutSeconds = Math.max(1, Math.ceil(request.timeoutMs / 1_000));
      const argv: string[] = [
        '-p',
        '--output-format',
        'stream-json',
        '--sandbox',
        '--mode',
        MODE_BY_PRESET[request.permissionPreset],
        '--print-timeout',
        `${timeoutSeconds}s`
      ];
      if (request.model) argv.push('--model', request.model);
      if (request.effort) argv.push('--effort', request.effort);
      if (request.resumeSessionId) argv.push('--conversation', request.resumeSessionId);
      argv.push('--', request.prompt);
      return {
        binary: binaryPath,
        argv
      };
    },
    parseStdoutLine(line: string): NormalizedCliEvent | null {
      const parsed = safeParseJson(line);
      if (!parsed) return null;
      const eventName = typeof parsed.event === 'string' ? parsed.event : '';

      if (eventName === 'init') {
        const conversationId = typeof parsed.conversation_id === 'string' && parsed.conversation_id.length > 0
          ? parsed.conversation_id
          : undefined;
        const initObj = parsed.init && typeof parsed.init === 'object' ? parsed.init as Record<string, unknown> : {};
        return {
          type: 'lifecycle',
          payload: {
            runtimeEvent: 'init',
            permissionMode: initObj.permission_mode ?? null,
            model: initObj.model ?? null
          },
          nativeSessionId: conversationId
        };
      }

      if (eventName === 'step_update') {
        const update = parsed.step_update && typeof parsed.step_update === 'object'
          ? parsed.step_update as Record<string, unknown>
          : {};
        const conversationId = typeof update.conversation_id === 'string' && update.conversation_id.length > 0
          ? update.conversation_id
          : undefined;
        const stepType = typeof update.step_type === 'string' ? update.step_type : 'unknown';
        const usageObj = update.usage && typeof update.usage === 'object'
          ? update.usage as Record<string, unknown>
          : undefined;
        const usage = usageObj ? {
          inputTokens: asNumber(usageObj.input_tokens),
          outputTokens: asNumber(usageObj.output_tokens),
          cacheReadTokens: asNumber(usageObj.cache_read_tokens),
          totalTokens: asNumber(usageObj.total_tokens),
          costUsd: null
        } : undefined;

        if (stepType === 'agent_response') {
          return {
            type: 'text_delta',
            payload: {
              runtimeEvent: 'step_update',
              stepType,
              state: update.state ?? null,
              text: typeof update.text_delta === 'string' ? update.text_delta : ''
            },
            nativeSessionId: conversationId,
            usage
          };
        }
        if (stepType === 'tool') {
          return {
            type: 'tool',
            payload: {
              runtimeEvent: 'step_update',
              stepType,
              state: update.state ?? null,
              toolName: typeof update.tool_name === 'string' ? update.tool_name : 'unknown'
            },
            nativeSessionId: conversationId,
            usage
          };
        }
        return {
          type: 'notice',
          payload: { runtimeEvent: 'step_update', stepType, state: update.state ?? null },
          nativeSessionId: conversationId,
          usage
        };
      }

      if (eventName === 'result') {
        const resultObj = parsed.result && typeof parsed.result === 'object'
          ? parsed.result as Record<string, unknown>
          : {};
        const conversationId = typeof resultObj.conversation_id === 'string' && resultObj.conversation_id.length > 0
          ? resultObj.conversation_id
          : undefined;
        const usageObj = resultObj.usage && typeof resultObj.usage === 'object'
          ? resultObj.usage as Record<string, unknown>
          : undefined;
        return {
          type: 'lifecycle',
          payload: {
            runtimeEvent: 'result',
            status: resultObj.status ?? 'ERROR',
            numTurns: asNumber(resultObj.num_turns) ?? null,
            error: typeof resultObj.error === 'string' ? resultObj.error : null
          },
          nativeSessionId: conversationId,
          usage: usageObj ? {
            inputTokens: asNumber(usageObj.input_tokens),
            outputTokens: asNumber(usageObj.output_tokens),
            cacheReadTokens: asNumber(usageObj.cache_read_tokens),
            totalTokens: asNumber(usageObj.total_tokens),
            costUsd: null
          } : undefined,
          terminalStatus: mapAntigravityTerminalStatus(resultObj.status),
          responseText: typeof resultObj.response === 'string' ? resultObj.response : undefined
        };
      }

      return {
        type: 'unknown',
        payload: { runtimeEvent: eventName || 'unknown' }
      };
    }
  };
}
