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
import { CLAUDE_CODE_MANIFEST } from '../managed-manifests.js';
import type {
  ManagedCliAuthInjection,
  ManagedCliLaunchRequest,
  ManagedCliLaunchSpec,
  ManagedCliSessionAdapter,
  NormalizedCliEvent
} from '../managed-cli-runner.js';
import { checkSemverCompatibility } from '../managed-runtime-installer.js';
import type { RuntimeProbeContext } from '../ports.js';

const PERMISSION_MODE_BY_PRESET: Readonly<Record<RuntimePermissionPreset, string>> = {
  'review-only': 'plan',
  'workspace-write': 'acceptEdits',
  'privileged-with-approval': 'default'
};

const CLAUDE_ACTION_MANIFEST: RuntimeActionManifest = Object.freeze({
  runtimeId: 'claude-code',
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
 * Official Claude Code CLI (`claude`) managed runtime adapter (#397, ADR 0011).
 *
 * Uses documented non-interactive headless mode:
 * `claude -p <prompt> --output-format stream-json --verbose --permission-mode <plan|acceptEdits|default>`
 * Never passes `--dangerously-skip-permissions`.
 */
export function createClaudeCodeAdapter(options?: {
  binaryPath?: string;
  installedVersion?: string | null;
  desiredVersion?: string | null;
  lastKnownGoodVersion?: string | null;
  provenanceVerified?: boolean;
}): ManagedCliSessionAdapter {
  const binaryPath = options?.binaryPath ?? CLAUDE_CODE_MANIFEST.binaryName;
  const installedVersion = options?.installedVersion ?? null;
  const { minCliVersion, maxCliVersion } = CLAUDE_CODE_MANIFEST.versionBounds;

  const probe = (context?: RuntimeProbeContext): RuntimeHealthProbe => {
    const checkedAt = (context?.now ?? new Date()).toISOString();
    if (!installedVersion) {
      return RuntimeHealthProbeSchema.parse({
        status: 'not_installed',
        checkedAt,
        installedVersion: null,
        compatible: false,
        reason: 'Claude Code CLI binary is not installed on this runner'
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
    runtimeId: CLAUDE_CODE_MANIFEST.runtimeId,
    binaryPath,
    actionManifest: () => CLAUDE_ACTION_MANIFEST,
    checkVersionCompatibility: (version) => checkSemverCompatibility(version, minCliVersion, maxCliVersion),
    probe,
    describe(context): RuntimeDescriptor {
      return RuntimeDescriptorSchema.parse({
        runtimeId: CLAUDE_CODE_MANIFEST.runtimeId,
        displayName: CLAUDE_CODE_MANIFEST.displayName,
        vendor: CLAUDE_CODE_MANIFEST.vendor,
        category: 'managed_cli',
        adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
        defaultForWorkspace: false,
        capabilities: CLAUDE_CODE_MANIFEST.capabilities,
        authMethods: [...CLAUDE_CODE_MANIFEST.authMethods],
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
        documentationUrl: CLAUDE_CODE_MANIFEST.documentationUrl
      });
    },
    authInjectionFor(method: RuntimeAuthMethodKind): ManagedCliAuthInjection | null {
      const envVar = CLAUDE_CODE_MANIFEST.authEnvVarByMethod[method];
      return envVar ? { kind: 'env', envVar } : null;
    },
    buildLaunchSpec(request: ManagedCliLaunchRequest): ManagedCliLaunchSpec {
      const argv: string[] = [
        '-p',
        '--output-format',
        'stream-json',
        '--verbose',
        '--permission-mode',
        PERMISSION_MODE_BY_PRESET[request.permissionPreset]
      ];
      if (request.model) argv.push('--model', request.model);
      if (request.maxTurns !== undefined && Number.isInteger(request.maxTurns) && request.maxTurns > 0) {
        argv.push('--max-turns', String(request.maxTurns));
      }
      if (request.resumeSessionId) {
        argv.push('--resume', request.resumeSessionId);
      }
      argv.push('--', request.prompt);
      return {
        binary: binaryPath,
        argv,
        extraEnv: {
          DISABLE_AUTOUPDATER: '1',
          CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1'
        }
      };
    },
    parseStdoutLine(line: string): NormalizedCliEvent | null {
      const parsed = safeParseJson(line);
      if (!parsed) return null;
      const type = typeof parsed.type === 'string' ? parsed.type : '';
      const sessionId = typeof parsed.session_id === 'string' && parsed.session_id.length > 0
        ? parsed.session_id
        : undefined;

      if (type === 'system') {
        return {
          type: 'lifecycle',
          payload: { runtimeEvent: 'system', subtype: parsed.subtype ?? 'init' },
          nativeSessionId: sessionId
        };
      }
      if (type === 'assistant') {
        const message = parsed.message && typeof parsed.message === 'object'
          ? parsed.message as Record<string, unknown>
          : {};
        const content = Array.isArray(message.content) ? message.content : [];
        const text = content
          .filter((part) => part && typeof part === 'object' && (part as Record<string, unknown>).type === 'text')
          .map((part) => String((part as Record<string, unknown>).text ?? ''))
          .join('');
        const toolUse = content.find((part) => part && typeof part === 'object' && (part as Record<string, unknown>).type === 'tool_use') as Record<string, unknown> | undefined;
        if (toolUse) {
          return {
            type: 'tool',
            payload: {
              runtimeEvent: 'tool_use',
              toolName: toolUse.name ?? 'unknown',
              phase: 'start',
              ...(text.length > 0 ? { text } : {})
            },
            nativeSessionId: sessionId
          };
        }
        return {
          type: 'text_delta',
          payload: { runtimeEvent: 'assistant', text },
          nativeSessionId: sessionId
        };
      }
      if (type === 'user') {
        return {
          type: 'tool',
          payload: { runtimeEvent: 'tool_result', phase: 'end' },
          nativeSessionId: sessionId
        };
      }
      if (type === 'result') {
        const usageObj = parsed.usage && typeof parsed.usage === 'object'
          ? parsed.usage as Record<string, unknown>
          : undefined;
        const isError = parsed.is_error === true || parsed.subtype === 'error_during_execution';
        const inputTokens = asNumber(usageObj?.input_tokens);
        const outputTokens = asNumber(usageObj?.output_tokens);
        const cacheReadTokens = asNumber(usageObj?.cache_read_input_tokens);
        return {
          type: 'lifecycle',
          payload: {
            runtimeEvent: 'result',
            subtype: parsed.subtype ?? (isError ? 'error' : 'success'),
            isError
          },
          nativeSessionId: sessionId,
          usage: usageObj ? {
            inputTokens,
            outputTokens,
            cacheReadTokens,
            totalTokens: inputTokens !== undefined && outputTokens !== undefined ? inputTokens + outputTokens : undefined,
            costUsd: asNumber(parsed.total_cost_usd) ?? null
          } : undefined,
          terminalStatus: isError ? 'FAILED' : 'SUCCEEDED',
          responseText: typeof parsed.result === 'string' ? parsed.result : undefined
        };
      }
      return {
        type: 'unknown',
        payload: { runtimeEvent: type || 'unknown' },
        nativeSessionId: sessionId
      };
    }
  };
}
