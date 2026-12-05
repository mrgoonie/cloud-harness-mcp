import { spawn } from 'node:child_process';
import { chmod, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import {
  HarnessError,
  type AgentEventType,
  type ExecutorNetworkProfile,
  type RuntimeAuthMethodKind,
  type RuntimeCredentialId,
  type RuntimeId,
  type RuntimePermissionPreset
} from '@cloud-harness/contracts';
import { SecretSnapshotRedactor } from '../output-redactor.js';
import type { CodingRuntimeAdapter } from './ports.js';
import type { RuntimeCredentialStore } from './runtime-credential-store.js';
import type { RuntimeRegistry } from './runtime-registry.js';

export type ManagedCliReasoningEffort = 'low' | 'medium' | 'high';

export type ManagedCliLaunchRequest = {
  prompt: string;
  cwd: string;
  permissionPreset: RuntimePermissionPreset;
  model?: string | undefined;
  effort?: ManagedCliReasoningEffort | undefined;
  resumeSessionId?: string | undefined;
  maxTurns?: number | undefined;
  timeoutMs: number;
};

export type ManagedCliLaunchSpec = {
  /** Absolute path or trusted binary name resolved on PATH. Never invoked through a shell. */
  binary: string;
  argv: readonly string[];
  /** Optional stdin payload written once after spawn, then EOF closed. */
  stdinPayload?: string | undefined;
  /** Non-secret adapter-specific env flags (e.g. disabling telemetry/update prompts). */
  extraEnv?: Readonly<Record<string, string>> | undefined;
};

export type ManagedCliUsage = {
  inputTokens?: number | undefined;
  outputTokens?: number | undefined;
  cacheReadTokens?: number | undefined;
  totalTokens?: number | undefined;
  costUsd?: number | null | undefined;
};

export type NormalizedCliEvent = {
  type: AgentEventType;
  payload: Record<string, unknown>;
  nativeSessionId?: string | undefined;
  usage?: ManagedCliUsage | undefined;
  terminalStatus?: 'SUCCEEDED' | 'FAILED' | 'CANCELLED' | 'TIMED_OUT' | undefined;
  responseText?: string | undefined;
};

/**
 * Auth injection strategy for a managed CLI auth method:
 * - `env`: inject secret directly into a named env var
 * - `file_env`: write secret with mode `0600` inside the ephemeral `0700` home and set env var to the file path
 */
export type ManagedCliAuthInjection =
  | { kind: 'env'; envVar: string }
  | { kind: 'file_env'; envVar: string; fileName: string };

/**
 * Extended adapter interface implemented by managed CLI runtimes.
 * Kept runtime-agnostic so `ManagedCliExecutionController` never branches on runtime names.
 */
export interface ManagedCliSessionAdapter extends CodingRuntimeAdapter {
  readonly binaryPath: string;
  authInjectionFor(method: RuntimeAuthMethodKind): ManagedCliAuthInjection | null;
  buildLaunchSpec(request: ManagedCliLaunchRequest): ManagedCliLaunchSpec;
  parseStdoutLine(line: string): NormalizedCliEvent | null;
}

export type ManagedCliRunRequest = {
  principalId: string;
  runtimeId: RuntimeId;
  credentialId: RuntimeCredentialId;
  workspaceId: string;
  workspaceNetworkProfile: ExecutorNetworkProfile;
  cwd: string;
  prompt: string;
  permissionPreset: RuntimePermissionPreset;
  model?: string | undefined;
  effort?: ManagedCliReasoningEffort | undefined;
  resumeSessionId?: string | undefined;
  maxTurns?: number | undefined;
  timeoutMs?: number | undefined;
  maxOutputBytes?: number | undefined;
  extraSecretsToRedact?: Readonly<Record<string, string>> | undefined;
  signal?: AbortSignal | undefined;
  onEvent?: ((event: NormalizedCliEvent) => void) | undefined;
};

export type ManagedCliRunResult = {
  runtimeId: RuntimeId;
  installedVersion: string;
  status: 'SUCCEEDED' | 'FAILED' | 'CANCELLED' | 'TIMED_OUT' | 'LIMIT_EXCEEDED';
  exitCode: number | null;
  nativeSessionId: string | null;
  usage: ManagedCliUsage | null;
  events: NormalizedCliEvent[];
  stderr: string;
  outputBytes: number;
  ephemeralHomeDir: string;
};

const DEFAULT_TIMEOUT_MS = 10 * 60 * 1_000;
const DEFAULT_MAX_OUTPUT_BYTES = 2 * 1024 * 1024;
const DEFAULT_MAX_EVENTS = 5_000;
const MAX_TURNS_CAP = 500;
const KILL_GRACE_MS = 2_000;

const ALLOWED_EFFORTS = new Set<ManagedCliReasoningEffort>(['low', 'medium', 'high']);

/**
 * Safe minimal base environment for spawned CLI processes: intentionally omits runner secrets,
 * Docker/Cloudflare/GitHub App variables, and host user credentials.
 */
const SAFE_BASE_ENV_KEYS = ['PATH', 'LANG', 'LC_ALL', 'TZ', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'NODE_EXTRA_CA_CERTS'] as const;

const RESERVED_EXACT_ENV_KEYS = new Set([
  'HOME',
  'PATH',
  'TMPDIR',
  'TEMP',
  'TMP',
  'SHELL',
  'ZDOTDIR',
  'PROMPT_COMMAND',
  'BASH_ENV',
  'ENV',
  'IFS',
  'NODE_OPTIONS',
  'RUBYOPT',
  'PERL5OPT',
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'ALL_PROXY',
  'NO_PROXY',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
  'NODE_EXTRA_CA_CERTS'
]);

const RESERVED_ENV_PREFIXES = [
  'LD_',
  'DYLD_',
  'XDG_',
  'GIT_',
  'PYTHON',
  'RUNNER_',
  'GITHUB_APP_',
  'DOCKER_',
  'ACCESS_',
  'CF_',
  'CLOUDFLARE_',
  'HARNESS_',
  'CH_',
  'NPM_',
  'UV_',
  'BUN_',
  'PNPM_'
] as const;

const ENV_VAR_NAME_PATTERN = /^[A-Z_][A-Z0-9_]{0,127}$/;
const SAFE_CREDENTIAL_FILENAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const SENSITIVE_JSON_KEY_PATTERN = /secret|key|token|password|credential|auth|cert|private/i;

const FORBIDDEN_UNSAFE_FLAGS = new Set([
  '--dangerously-skip-permissions',
  '--dangerously-bypass-approvals-and-sandbox',
  '--allow-dangerously-skip-permissions',
  '--yolo',
  '--no-sandbox'
]);

const FORBIDDEN_FLAG_VALUES: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ['--permission-mode', new Set(['bypasspermissions', 'dontask'])],
  ['--sandbox', new Set(['danger-full-access', 'false', 'off', 'none'])],
  ['-s', new Set(['danger-full-access', 'false', 'off', 'none'])],
  ['--ask-for-approval', new Set(['never'])],
  ['-a', new Set(['never'])],
  ['--mode', new Set(['yolo', 'bypass', 'bypasspermissions'])]
]);

const FORBIDDEN_CONFIG_OVERRIDE_PATTERN = /\b(?:approval_policy\s*=\s*["']?never["']?|sandbox_mode\s*=\s*["']?danger-full-access["']?)/i;

function isForbiddenEnvKey(key: string): boolean {
  const upper = key.toUpperCase();
  if (RESERVED_EXACT_ENV_KEYS.has(upper)) return true;
  return RESERVED_ENV_PREFIXES.some((prefix) => upper.startsWith(prefix));
}

function isManagedCliSessionAdapter(adapter: CodingRuntimeAdapter): adapter is ManagedCliSessionAdapter {
  const candidate = adapter as Partial<ManagedCliSessionAdapter>;
  return (
    typeof candidate.binaryPath === 'string' &&
    typeof candidate.authInjectionFor === 'function' &&
    typeof candidate.buildLaunchSpec === 'function' &&
    typeof candidate.parseStdoutLine === 'function'
  );
}

function hasControlCharacter(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

function validateSafeOptionValue(fieldName: string, value: string | undefined): void {
  if (value === undefined) return;
  if (value.length === 0 || value.length > 256 || value.startsWith('-') || hasControlCharacter(value)) {
    throw new HarnessError(
      'INVALID_INPUT',
      `${fieldName} must not be empty, start with "-", or contain control characters`,
      400,
      false
    );
  }
}

function collectSecretRedactionEntries(
  runtimeId: RuntimeId,
  secretValue: string,
  extraSecretsToRedact?: Readonly<Record<string, string>>
): Record<string, string> {
  const entries: Record<string, string> = { ...(extraSecretsToRedact ?? {}) };
  const prefix = `RUNTIME_CREDENTIAL_${runtimeId.toUpperCase().replaceAll('-', '_')}`;
  let idx = 0;

  const register = (raw: string) => {
    if (raw.length < 4) return;
    entries[`${prefix}_${idx++}`] = raw;
    const jsonEscaped = JSON.stringify(raw).slice(1, -1);
    if (jsonEscaped !== raw && jsonEscaped.length >= 4) {
      entries[`${prefix}_ESC_${idx++}`] = jsonEscaped;
    }
  };

  register(secretValue);

  const trimmed = secretValue.trim();
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      let leafCount = 0;
      const walk = (node: unknown, keyHint: string, depth: number) => {
        if (depth > 8 || leafCount >= 64 || node === null || node === undefined) return;
        if (typeof node === 'string') {
          if ((SENSITIVE_JSON_KEY_PATTERN.test(keyHint) && node.length >= 4) || node.length >= 8) {
            leafCount += 1;
            register(node);
          }
          return;
        }
        if (Array.isArray(node)) {
          for (const item of node) walk(item, keyHint, depth + 1);
          return;
        }
        if (typeof node === 'object') {
          for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
            walk(v, k, depth + 1);
          }
        }
      };
      walk(parsed, '', 0);
    } catch {
      // Not valid JSON; raw secretValue already registered above.
    }
  }

  return entries;
}

function assertLaunchSpecSafe(
  launchSpec: ManagedCliLaunchSpec,
  expectedBinaryPath: string,
  secretValue: string
): void {
  if (
    launchSpec.binary.length === 0 ||
    hasControlCharacter(launchSpec.binary) ||
    launchSpec.binary !== expectedBinaryPath
  ) {
    throw new HarnessError('INTERNAL_ERROR', 'runtime adapter returned an invalid or unexpected binary path', 500, false);
  }

  let seenEndOfOptions = false;
  for (let i = 0; i < launchSpec.argv.length; i += 1) {
    const arg = launchSpec.argv[i]!;
    if (arg.includes('\0')) {
      throw new HarnessError('INVALID_INPUT', 'launch argv must not contain NUL bytes', 400, false);
    }
    if (secretValue.length > 0 && arg.includes(secretValue)) {
      throw new HarnessError('INTERNAL_ERROR', 'runtime adapter attempted to place a credential in process argv', 500, false);
    }
    if (seenEndOfOptions) continue;
    if (arg === '--') {
      seenEndOfOptions = true;
      continue;
    }
    const eqIndex = arg.indexOf('=');
    const flagName = (eqIndex === -1 ? arg : arg.slice(0, eqIndex)).toLowerCase();
    const inlineValue = eqIndex === -1 ? undefined : arg.slice(eqIndex + 1);

    if (FORBIDDEN_UNSAFE_FLAGS.has(flagName) || flagName.startsWith('--dangerously-')) {
      throw new HarnessError('FORBIDDEN', `unsafe CLI flag "${flagName}" is forbidden by harness policy`, 403, false);
    }
    if (flagName === '-c' || flagName === '--config') {
      const configValue = inlineValue ?? launchSpec.argv[i + 1];
      if (configValue && FORBIDDEN_CONFIG_OVERRIDE_PATTERN.test(configValue)) {
        throw new HarnessError('FORBIDDEN', 'unsafe CLI config override is forbidden by harness policy', 403, false);
      }
    }
    const forbiddenValues = FORBIDDEN_FLAG_VALUES.get(flagName);
    if (forbiddenValues) {
      const candidateValue = (inlineValue ?? launchSpec.argv[i + 1])?.toLowerCase();
      if (candidateValue && forbiddenValues.has(candidateValue)) {
        throw new HarnessError(
          'FORBIDDEN',
          `unsafe CLI option "${flagName}=${candidateValue}" is forbidden by harness policy`,
          403,
          false
        );
      }
    }
  }

  if (launchSpec.stdinPayload !== undefined && secretValue.length > 0 && launchSpec.stdinPayload.includes(secretValue)) {
    throw new HarnessError('INTERNAL_ERROR', 'runtime adapter attempted to place a credential in process stdin', 500, false);
  }

  if (launchSpec.extraEnv) {
    for (const [k, v] of Object.entries(launchSpec.extraEnv)) {
      if (!ENV_VAR_NAME_PATTERN.test(k) || isForbiddenEnvKey(k)) {
        throw new HarnessError('FORBIDDEN', `adapter extraEnv key "${k}" is not allowed`, 403, false);
      }
      if (v.includes('\0')) {
        throw new HarnessError('INVALID_INPUT', 'adapter extraEnv values must not contain NUL bytes', 400, false);
      }
      if (secretValue.length > 0 && v.includes(secretValue)) {
        throw new HarnessError('INTERNAL_ERROR', 'runtime adapter attempted to place a credential in extraEnv', 500, false);
      }
    }
  }
}

function buildMinimalEnv(
  ephemeralHome: string,
  adapterEnv: Readonly<Record<string, string>> | undefined,
  authEnv: Readonly<Record<string, string>>
): Record<string, string> {
  const env: Record<string, string> = {};
  for (const key of SAFE_BASE_ENV_KEYS) {
    const val = process.env[key];
    if (val !== undefined) env[key] = val;
  }
  env.HOME = ephemeralHome;
  env.XDG_CONFIG_HOME = join(ephemeralHome, '.config');
  env.XDG_CACHE_HOME = join(ephemeralHome, '.cache');
  env.TMPDIR = ephemeralHome;
  if (adapterEnv) {
    for (const [k, v] of Object.entries(adapterEnv)) {
      if (isForbiddenEnvKey(k) || Object.prototype.hasOwnProperty.call(authEnv, k)) {
        throw new HarnessError('FORBIDDEN', `adapter extraEnv key "${k}" is reserved`, 403, false);
      }
      env[k] = v;
    }
  }
  for (const [k, v] of Object.entries(authEnv)) {
    env[k] = v;
  }
  return env;
}

function killProcessGroup(pid: number | undefined, signal: NodeJS.Signals): void {
  if (!pid || pid <= 0) return;
  try {
    process.kill(-pid, signal);
  } catch {
    try {
      process.kill(pid, signal);
    } catch {
      // Process already exited.
    }
  }
}

/**
 * Runtime-agnostic controller for executing bounded, non-interactive managed CLI sessions
 * (#397, #748, ADR 0011).
 *
 * Security invariants enforced here (never delegated to prompts or CLI flags):
 * 1. Fails closed on incompatible CLI version or unhealthy runtime status before spawning.
 * 2. Fails closed on `network-none` workspaces (`NETWORK_PROFILE_INCOMPATIBLE`).
 * 3. Rejects unsafe `--dangerously-*` / `--yolo` / `--no-sandbox` / bypass flags and forbidden env overrides.
 * 4. Resolves scoped encrypted credentials per run and writes any file-based credential (`0600`)
 *    into an ephemeral `0700` home directory always wiped in `finally`.
 * 5. Redacts resolved credentials (including nested JSON fields and JSON-escaped forms) and extra
 *    secrets from stdout, stderr, nativeSessionId, and parsed events.
 * 6. Enforces timeout, `maxOutputBytes`, AbortSignal cancellation, subscriber error isolation, and
 *    process-group termination.
 */
export class ManagedCliExecutionController {
  private readonly activeCounts = new Map<RuntimeId, number>();

  constructor(
    private readonly registry: RuntimeRegistry,
    private readonly credentials: RuntimeCredentialStore
  ) {}

  activeSessionCount(runtimeId: RuntimeId): number {
    return this.activeCounts.get(runtimeId) ?? 0;
  }

  async run(request: ManagedCliRunRequest): Promise<ManagedCliRunResult> {
    if (request.prompt.trim().length === 0 || request.prompt.includes('\0')) {
      throw new HarnessError('INVALID_INPUT', 'prompt must be non-empty and contain no NUL bytes', 400, false);
    }
    if (request.cwd.trim().length === 0 || hasControlCharacter(request.cwd)) {
      throw new HarnessError('INVALID_INPUT', 'cwd must be non-empty and contain no control characters', 400, false);
    }
    if (
      request.maxTurns !== undefined &&
      (!Number.isInteger(request.maxTurns) || request.maxTurns < 1 || request.maxTurns > MAX_TURNS_CAP)
    ) {
      throw new HarnessError('INVALID_INPUT', `maxTurns must be an integer between 1 and ${MAX_TURNS_CAP}`, 400, false);
    }
    if (request.effort !== undefined && !ALLOWED_EFFORTS.has(request.effort)) {
      throw new HarnessError('INVALID_INPUT', 'effort must be one of low, medium, high', 400, false);
    }
    validateSafeOptionValue('model', request.model);
    validateSafeOptionValue('resumeSessionId', request.resumeSessionId);

    const adapter = this.registry.require(request.runtimeId);
    if (!isManagedCliSessionAdapter(adapter)) {
      throw new HarnessError('NOT_SUPPORTED', `runtime "${request.runtimeId}" does not support managed CLI execution`, 400, false);
    }

    const descriptor = await this.registry.describe(request.runtimeId);
    if (
      (descriptor.health.status !== 'ready' && descriptor.health.status !== 'degraded') ||
      !descriptor.health.compatible ||
      !descriptor.health.installedVersion
    ) {
      throw new HarnessError(
        'CONFLICT',
        descriptor.health.reason ?? `runtime "${request.runtimeId}" is not ready or version-compatible`,
        409,
        false
      );
    }
    const versionCheck = adapter.checkVersionCompatibility(descriptor.health.installedVersion);
    if (!versionCheck.compatible) {
      throw new HarnessError('CONFLICT', versionCheck.reason, 409, false);
    }

    const networkCheck = await this.registry.checkNetworkCompatibility(
      request.runtimeId,
      request.workspaceNetworkProfile
    );
    if (!networkCheck.allowed) {
      throw new HarnessError('CONFLICT', networkCheck.reason, 409, false);
    }

    if (!descriptor.capabilities.permissionPresets.includes(request.permissionPreset)) {
      throw new HarnessError(
        'INVALID_INPUT',
        `permission preset "${request.permissionPreset}" is not supported by runtime "${request.runtimeId}"`,
        400,
        false
      );
    }

    if (request.resumeSessionId && !descriptor.capabilities.sessionContinuable) {
      throw new HarnessError(
        'NOT_SUPPORTED',
        `runtime "${request.runtimeId}" does not support session continuation`,
        400,
        false
      );
    }

    const resolvedCredential = this.credentials.resolveForRun({
      principalId: request.principalId,
      credentialId: request.credentialId,
      runtimeId: request.runtimeId,
      workspaceId: request.workspaceId
    });

    const authInjection = adapter.authInjectionFor(resolvedCredential.metadata.authMethod);
    if (!authInjection) {
      throw new HarnessError(
        'NOT_SUPPORTED',
        `runtime "${request.runtimeId}" has no headless credential injector for auth method "${resolvedCredential.metadata.authMethod}"`,
        400,
        false
      );
    }
    if (!ENV_VAR_NAME_PATTERN.test(authInjection.envVar) || isForbiddenEnvKey(authInjection.envVar)) {
      throw new HarnessError('INTERNAL_ERROR', 'runtime adapter returned an invalid or reserved auth env var', 500, false);
    }
    if (
      authInjection.kind === 'file_env' &&
      (!SAFE_CREDENTIAL_FILENAME_PATTERN.test(authInjection.fileName) || authInjection.fileName.includes('..'))
    ) {
      throw new HarnessError('INTERNAL_ERROR', 'runtime adapter returned an invalid auth credential filename', 500, false);
    }

    const timeoutMs = Math.max(250, request.timeoutMs ?? DEFAULT_TIMEOUT_MS);
    const maxOutputBytes = Math.max(1_024, request.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES);
    const launchSpec = adapter.buildLaunchSpec({
      prompt: request.prompt,
      cwd: request.cwd,
      permissionPreset: request.permissionPreset,
      model: request.model,
      effort: request.effort,
      resumeSessionId: request.resumeSessionId,
      maxTurns: request.maxTurns,
      timeoutMs
    });

    // Infrastructure guardrail: never permit unsafe auto-approve flags, reserved env overrides, or credential leaks.
    assertLaunchSpecSafe(launchSpec, adapter.binaryPath, resolvedCredential.secretValue);

    // Check pre-aborted signal BEFORE touching disk or writing any 0600 credential file.
    if (request.signal?.aborted) {
      return {
        runtimeId: request.runtimeId,
        installedVersion: descriptor.health.installedVersion,
        status: 'CANCELLED',
        exitCode: null,
        nativeSessionId: null,
        usage: null,
        events: [],
        stderr: '',
        outputBytes: 0,
        ephemeralHomeDir: ''
      };
    }

    const redactor = new SecretSnapshotRedactor(
      collectSecretRedactionEntries(request.runtimeId, resolvedCredential.secretValue, request.extraSecretsToRedact)
    );

    const ephemeralHome = await mkdtemp(join(tmpdir(), 'ch-cli-home-'));
    let activeIncremented = false;

    try {
      await chmod(ephemeralHome, 0o700);

      const authEnv: Record<string, string> = {};
      if (authInjection.kind === 'env') {
        authEnv[authInjection.envVar] = resolvedCredential.secretValue;
      } else {
        const credFile = join(ephemeralHome, authInjection.fileName);
        await writeFile(credFile, resolvedCredential.secretValue, { mode: 0o600, encoding: 'utf8' });
        await chmod(credFile, 0o600);
        authEnv[authInjection.envVar] = credFile;
      }

      const env = buildMinimalEnv(ephemeralHome, launchSpec.extraEnv, authEnv);
      this.activeCounts.set(request.runtimeId, this.activeSessionCount(request.runtimeId) + 1);
      activeIncremented = true;

      return await this.executeProcess({
        adapter,
        runtimeId: request.runtimeId,
        installedVersion: descriptor.health.installedVersion,
        launchSpec,
        cwd: request.cwd,
        env,
        timeoutMs,
        maxOutputBytes,
        redactor,
        ephemeralHome,
        signal: request.signal,
        onEvent: request.onEvent
      });
    } finally {
      if (activeIncremented) {
        const nextCount = this.activeSessionCount(request.runtimeId) - 1;
        if (nextCount <= 0) this.activeCounts.delete(request.runtimeId);
        else this.activeCounts.set(request.runtimeId, nextCount);
      }
      await rm(ephemeralHome, { recursive: true, force: true }).catch(() => undefined);
    }
  }

  private async executeProcess(params: {
    adapter: ManagedCliSessionAdapter;
    runtimeId: RuntimeId;
    installedVersion: string;
    launchSpec: ManagedCliLaunchSpec;
    cwd: string;
    env: Record<string, string>;
    timeoutMs: number;
    maxOutputBytes: number;
    redactor: SecretSnapshotRedactor;
    ephemeralHome: string;
    signal?: AbortSignal | undefined;
    onEvent?: ((event: NormalizedCliEvent) => void) | undefined;
  }): Promise<ManagedCliRunResult> {
    return await new Promise<ManagedCliRunResult>((resolve, reject) => {
      if (params.signal?.aborted) {
        resolve({
          runtimeId: params.runtimeId,
          installedVersion: params.installedVersion,
          status: 'CANCELLED',
          exitCode: null,
          nativeSessionId: null,
          usage: null,
          events: [],
          stderr: '',
          outputBytes: 0,
          ephemeralHomeDir: params.ephemeralHome
        });
        return;
      }

      const child = spawn(params.launchSpec.binary, [...params.launchSpec.argv], {
        cwd: params.cwd,
        env: params.env,
        detached: true,
        shell: false,
        stdio: ['pipe', 'pipe', 'pipe']
      });

      const stdoutRedactor = params.redactor.createStream();
      const stderrRedactor = params.redactor.createStream();
      const stdoutDecoder = new StringDecoder('utf8');
      const stderrDecoder = new StringDecoder('utf8');
      const events: NormalizedCliEvent[] = [];
      const stderrParts: string[] = [];
      let stdoutLineBuffer = '';
      let outputBytes = 0;
      let nativeSessionId: string | null = null;
      let latestUsage: ManagedCliUsage | null = null;
      let parsedTerminal: 'SUCCEEDED' | 'FAILED' | 'CANCELLED' | 'TIMED_OUT' | undefined;
      let forcedStatus: 'CANCELLED' | 'TIMED_OUT' | 'LIMIT_EXCEEDED' | null = null;
      let settled = false;
      let killTimer: NodeJS.Timeout | undefined;

      const terminate = (reason: 'CANCELLED' | 'TIMED_OUT' | 'LIMIT_EXCEEDED') => {
        if (forcedStatus !== null) return;
        forcedStatus = reason;
        killProcessGroup(child.pid, 'SIGTERM');
        if (!killTimer) {
          killTimer = setTimeout(() => killProcessGroup(child.pid, 'SIGKILL'), KILL_GRACE_MS);
          killTimer.unref();
        }
      };

      const timeoutTimer = setTimeout(() => terminate('TIMED_OUT'), params.timeoutMs);
      timeoutTimer.unref();

      const onAbort = () => terminate('CANCELLED');
      params.signal?.addEventListener('abort', onAbort, { once: true });

      const consumeLine = (rawLine: string) => {
        const trimmed = rawLine.trim();
        if (!trimmed) return;
        let parsed: NormalizedCliEvent | null = null;
        try {
          parsed = params.adapter.parseStdoutLine(trimmed);
        } catch {
          return;
        }
        if (!parsed) return;
        const sanitizedNativeSessionId = parsed.nativeSessionId !== undefined
          ? params.redactor.sanitizeString(parsed.nativeSessionId)
          : undefined;
        const sanitizedEvent: NormalizedCliEvent = {
          ...parsed,
          payload: params.redactor.sanitizeObject(parsed.payload),
          ...(sanitizedNativeSessionId !== undefined ? { nativeSessionId: sanitizedNativeSessionId } : {}),
          ...(parsed.responseText !== undefined ? { responseText: params.redactor.sanitizeString(parsed.responseText) } : {})
        };
        if (sanitizedEvent.nativeSessionId) nativeSessionId = sanitizedEvent.nativeSessionId;
        if (sanitizedEvent.usage) latestUsage = sanitizedEvent.usage;
        if (sanitizedEvent.terminalStatus) parsedTerminal = sanitizedEvent.terminalStatus;
        if (events.length < DEFAULT_MAX_EVENTS) {
          events.push(sanitizedEvent);
        }
        if (params.onEvent) {
          try {
            params.onEvent(sanitizedEvent);
          } catch {
            // Isolate observer failures so a misbehaving subscriber cannot crash or leak the run.
          }
        }
      };

      const accountBytes = (chunk: Buffer): boolean => {
        if (forcedStatus !== null) return false;
        outputBytes += chunk.length;
        if (outputBytes > params.maxOutputBytes) {
          terminate('LIMIT_EXCEEDED');
          return false;
        }
        return true;
      };

      child.stdout.on('data', (chunk: Buffer) => {
        if (!accountBytes(chunk)) return;
        const safeText = stdoutDecoder.write(stdoutRedactor.processChunk(chunk));
        stdoutLineBuffer += safeText;
        let newlineIdx = stdoutLineBuffer.indexOf('\n');
        while (newlineIdx !== -1) {
          const line = stdoutLineBuffer.slice(0, newlineIdx);
          stdoutLineBuffer = stdoutLineBuffer.slice(newlineIdx + 1);
          consumeLine(line);
          newlineIdx = stdoutLineBuffer.indexOf('\n');
        }
      });

      child.stderr.on('data', (chunk: Buffer) => {
        if (!accountBytes(chunk)) return;
        const safeText = stderrDecoder.write(stderrRedactor.processChunk(chunk));
        if (safeText.length > 0) stderrParts.push(safeText);
      });

      child.stdin.on('error', () => {
        // Ignore EPIPE when child exits before consuming stdin or fails to spawn.
      });
      if (params.launchSpec.stdinPayload !== undefined) {
        child.stdin.write(params.launchSpec.stdinPayload, 'utf8');
      }
      child.stdin.end();

      const cleanupTimers = () => {
        clearTimeout(timeoutTimer);
        if (killTimer) clearTimeout(killTimer);
        params.signal?.removeEventListener('abort', onAbort);
      };

      child.once('error', (error) => {
        if (settled) return;
        settled = true;
        cleanupTimers();
        reject(new HarnessError('UNAVAILABLE', `failed to launch managed CLI: ${error.name}`, 503, true));
      });

      child.once('close', (code) => {
        if (settled) return;
        settled = true;
        cleanupTimers();
        const trailingStdout = stdoutDecoder.write(stdoutRedactor.flush()) + stdoutDecoder.end();
        if (trailingStdout) stdoutLineBuffer += trailingStdout;
        if (stdoutLineBuffer.trim().length > 0 && forcedStatus !== 'LIMIT_EXCEEDED') {
          consumeLine(stdoutLineBuffer);
        }
        const trailingStderr = stderrDecoder.write(stderrRedactor.flush()) + stderrDecoder.end();
        if (trailingStderr) stderrParts.push(trailingStderr);

        let finalStatus: ManagedCliRunResult['status'];
        if (forcedStatus !== null) {
          finalStatus = forcedStatus;
        } else if (code !== 0) {
          finalStatus = parsedTerminal === 'CANCELLED' || parsedTerminal === 'TIMED_OUT'
            ? parsedTerminal
            : 'FAILED';
        } else {
          finalStatus = parsedTerminal ?? 'SUCCEEDED';
        }

        resolve({
          runtimeId: params.runtimeId,
          installedVersion: params.installedVersion,
          status: finalStatus,
          exitCode: code,
          nativeSessionId,
          usage: latestUsage,
          events,
          stderr: params.redactor.sanitizeString(stderrParts.join('')),
          outputBytes,
          ephemeralHomeDir: params.ephemeralHome
        });
      });
    });
  }
}
