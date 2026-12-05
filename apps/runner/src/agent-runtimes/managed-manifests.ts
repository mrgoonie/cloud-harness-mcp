import {
  CODING_RUNTIME_ADAPTER_API_VERSION,
  type ManagedRuntimeArtifactManifest,
  type RuntimeAuthCapability,
  type RuntimeAuthMethodKind,
  type RuntimeCapabilities,
  type RuntimeId
} from '@cloud-harness/contracts';
import type { ManagedRuntimeVersionBounds } from './managed-runtime-installer.js';

/**
 * Curated versioned manifests, auth capability matrices, and headless CLI metadata for
 * official external coding CLIs (#397: Claude Code & Codex CLI; #748: Antigravity CLI).
 *
 * Kept intentionally separate from shared control-plane core (`runtime-registry.ts`,
 * `command-broker.ts`, `managed-runtime-installer.ts`, `runtime-credential-store.ts`).
 *
 * Every unsupported or unverified hosted subscription auth path is explicitly gated with
 * `hostedProductionAllowed: false` and a clear reason rather than guessed or bypassed.
 */
export type ManagedCliManifestDefinition = {
  readonly runtimeId: RuntimeId;
  readonly displayName: string;
  readonly vendor: string;
  readonly binaryName: string;
  readonly documentationUrl: string;
  readonly versionBounds: ManagedRuntimeVersionBounds;
  readonly capabilities: RuntimeCapabilities;
  readonly authMethods: readonly RuntimeAuthCapability[];
  readonly authEnvVarByMethod: Readonly<Partial<Record<RuntimeAuthMethodKind, string>>>;
  readonly curatedArtifacts: readonly ManagedRuntimeArtifactManifest[];
};

export const CLAUDE_CODE_MANIFEST: ManagedCliManifestDefinition = Object.freeze<ManagedCliManifestDefinition>({
  runtimeId: 'claude-code',
  displayName: 'Claude Code CLI',
  vendor: 'Anthropic',
  binaryName: 'claude',
  documentationUrl: 'https://code.claude.com/docs/en/headless',
  versionBounds: { minCliVersion: '2.1.0', maxCliVersion: '2.99.99' },
  capabilities: {
    sessionPersisted: true,
    sessionContinuable: true,
    runResumable: false,
    attemptRecoverable: false,
    streamingEvents: true,
    structuredJsonOutput: true,
    steering: { support: 'unsupported', reason: 'claude -p runs bounded non-interactive turns; use followUp with session resume' },
    followUp: { support: 'supported' },
    cancellation: { support: 'supported' },
    nativeToolExecution: true,
    permissionPresets: ['review-only', 'workspace-write', 'privileged-with-approval'],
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
      method: 'setup_token',
      billingClass: 'subscription',
      support: 'requires_authorization',
      headlessEligible: true,
      hostedProductionAllowed: false,
      reason: 'Self-hosted owner verification required; hosted SaaS subscription proxying is disabled'
    },
    {
      method: 'cli_interactive_login',
      billingClass: 'subscription',
      support: 'unsupported',
      headlessEligible: false,
      hostedProductionAllowed: false,
      reason: 'Interactive browser login is not eligible for non-interactive headless runs'
    }
  ],
  authEnvVarByMethod: {
    api_key: 'ANTHROPIC_API_KEY',
    setup_token: 'CLAUDE_CODE_OAUTH_TOKEN'
  },
  curatedArtifacts: [
    {
      runtimeId: 'claude-code',
      adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
      version: '2.1.261',
      platform: 'linux-x64',
      installSource: 'npm_pinned',
      packageSpec: '@anthropic-ai/claude-code@2.1.261',
      sha256: null,
      provenanceVerified: false,
      license: 'Commercial (Anthropic)',
      officialDocsUrl: 'https://code.claude.com/docs/en/overview'
    },
    {
      runtimeId: 'claude-code',
      adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
      version: '2.1.261',
      platform: 'linux-arm64',
      installSource: 'npm_pinned',
      packageSpec: '@anthropic-ai/claude-code@2.1.261',
      sha256: null,
      provenanceVerified: false,
      license: 'Commercial (Anthropic)',
      officialDocsUrl: 'https://code.claude.com/docs/en/overview'
    }
  ]
});

export const CODEX_CLI_MANIFEST: ManagedCliManifestDefinition = Object.freeze<ManagedCliManifestDefinition>({
  runtimeId: 'codex-cli',
  displayName: 'OpenAI Codex CLI',
  vendor: 'OpenAI',
  binaryName: 'codex',
  documentationUrl: 'https://developers.openai.com/codex/',
  versionBounds: { minCliVersion: '0.114.0', maxCliVersion: '0.999.99' },
  capabilities: {
    sessionPersisted: true,
    sessionContinuable: true,
    runResumable: false,
    attemptRecoverable: false,
    streamingEvents: true,
    structuredJsonOutput: true,
    steering: { support: 'unsupported', reason: 'codex exec runs bounded non-interactive turns; use followUp on same account' },
    followUp: { support: 'supported' },
    cancellation: { support: 'supported' },
    nativeToolExecution: true,
    permissionPresets: ['review-only', 'workspace-write', 'privileged-with-approval'],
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
      method: 'cli_device_login',
      billingClass: 'subscription',
      support: 'requires_authorization',
      headlessEligible: true,
      hostedProductionAllowed: false,
      reason: 'Self-hosted owner verification required; hosted SaaS ChatGPT-plan inference remains gated (#380)'
    },
    {
      method: 'cli_interactive_login',
      billingClass: 'subscription',
      support: 'unsupported',
      headlessEligible: false,
      hostedProductionAllowed: false,
      reason: 'Interactive browser login is not eligible for non-interactive headless runs'
    }
  ],
  authEnvVarByMethod: {
    api_key: 'CODEX_API_KEY'
  },
  curatedArtifacts: [
    {
      runtimeId: 'codex-cli',
      adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
      version: '0.174.0',
      platform: 'linux-x64',
      installSource: 'npm_pinned',
      packageSpec: '@openai/codex@0.174.0',
      sha256: null,
      provenanceVerified: false,
      license: 'Apache-2.0',
      officialDocsUrl: 'https://developers.openai.com/codex/'
    },
    {
      runtimeId: 'codex-cli',
      adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
      version: '0.174.0',
      platform: 'linux-arm64',
      installSource: 'npm_pinned',
      packageSpec: '@openai/codex@0.174.0',
      sha256: null,
      provenanceVerified: false,
      license: 'Apache-2.0',
      officialDocsUrl: 'https://developers.openai.com/codex/'
    }
  ]
});

export const ANTIGRAVITY_CLI_MANIFEST: ManagedCliManifestDefinition = Object.freeze<ManagedCliManifestDefinition>({
  runtimeId: 'antigravity-cli',
  displayName: 'Google Antigravity CLI',
  vendor: 'Google',
  binaryName: 'agy',
  documentationUrl: 'https://antigravity.google/docs/cli/headless/',
  versionBounds: { minCliVersion: '1.5.7', maxCliVersion: '1.99.99' },
  capabilities: {
    sessionPersisted: true,
    sessionContinuable: true,
    runResumable: false,
    attemptRecoverable: false,
    streamingEvents: true,
    structuredJsonOutput: true,
    steering: { support: 'unsupported', reason: 'agy -p runs bounded headless turns; stream-json stdin sessions are deferred' },
    followUp: { support: 'supported' },
    cancellation: { support: 'supported' },
    nativeToolExecution: true,
    permissionPresets: ['review-only', 'workspace-write', 'privileged-with-approval'],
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
      hostedProductionAllowed: true
    },
    {
      method: 'cli_interactive_login',
      billingClass: 'subscription',
      support: 'unsupported',
      headlessEligible: false,
      hostedProductionAllowed: false,
      reason: 'Consumer Google interactive sign-in is disabled in headless remote runner deployments until eligible'
    }
  ],
  authEnvVarByMethod: {
    api_key: 'GEMINI_API_KEY',
    cloud_adc: 'GOOGLE_APPLICATION_CREDENTIALS'
  },
  curatedArtifacts: [
    {
      runtimeId: 'antigravity-cli',
      adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
      version: '1.5.14',
      platform: 'linux-x64',
      installSource: 'official_release_tarball',
      packageSpec: 'antigravity-cli@1.5.14',
      sha256: null,
      provenanceVerified: false,
      license: 'Google Terms of Service',
      officialDocsUrl: 'https://antigravity.google/docs/cli/headless/'
    },
    {
      runtimeId: 'antigravity-cli',
      adapterApiVersion: CODING_RUNTIME_ADAPTER_API_VERSION,
      version: '1.5.14',
      platform: 'linux-arm64',
      installSource: 'official_release_tarball',
      packageSpec: 'antigravity-cli@1.5.14',
      sha256: null,
      provenanceVerified: false,
      license: 'Google Terms of Service',
      officialDocsUrl: 'https://antigravity.google/docs/cli/headless/'
    }
  ]
});

export const CURATED_MANAGED_CLI_MANIFESTS: readonly ManagedCliManifestDefinition[] = Object.freeze([
  CLAUDE_CODE_MANIFEST,
  CODEX_CLI_MANIFEST,
  ANTIGRAVITY_CLI_MANIFEST
]);

export function lookupManagedAuthCapability(
  manifests: readonly ManagedCliManifestDefinition[],
  runtimeId: RuntimeId,
  authMethod: RuntimeAuthMethodKind
): RuntimeAuthCapability | undefined {
  const manifest = manifests.find((entry) => entry.runtimeId === runtimeId);
  return manifest?.authMethods.find((entry) => entry.method === authMethod);
}
