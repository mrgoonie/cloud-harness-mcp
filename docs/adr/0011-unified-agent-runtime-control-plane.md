# ADR 0011: Unified agent runtime control plane, managed CLI runtimes, and policy-aware accounts

- **Status:** Accepted
- **Date:** 2026-12-04
- **Issues:** #416 (control plane), #397 (managed Claude Code / Codex CLI runtimes), #717 (Personal/Team runtime accounts, quota, and policy-aware admission), #681 (React Dashboard runtime settings & structured result)

## Context

Cloud Harness originally built coding-agent execution around a single embedded runtime (`pi-coding`, plus the opt-in `pi-durable` engine in [ADR 0010](0010-agent-session-persistence.md)). Today:

- `apps/runner/src/agent-manager.ts` owns agent lifecycle, principal/workspace/generation fencing, idempotent messages, budgets, effect reconciliation, and cleanup.
- `apps/runner/src/agent-runtime-adapter.ts` abstracts only the Pi session-storage channel (`pi-coding` vs `pi-durable`).
- `apps/runner/src/agent-governance/runtime-adapters.ts` records `RuntimeActionManifest` and `PI_RUNTIME_MANIFEST` (`brokered` vs `native` operations and `TraceCoverage`).
- `packages/contracts/src/agent-events-api.ts` and `apps/runner/src/agent-event-store.ts` (`#416` slice 1) provide the canonical execution identity (`missionId`, `lineageRootId`, `runId`, `attemptId`, `agentId`, `generation`, `workspaceId`) and replayable byte-offset `AgentEvent` stream.

Operators also want to install, authenticate, and orchestrate official external coding CLIs — **Claude Code (`claude`)**, **OpenAI Codex CLI (`codex`)**, and **Google Antigravity CLI (`agy`)** — alongside Pi, driven through **one** control plane shared by MCP clients and Dashboard 2.0, with Personal/Team account isolation and quota-aware admission.

Without a single architectural boundary, managed CLI support would fork a second agent lifecycle, a second credential store, and hardcoded `runtime === '...'` switches across API, runner, and Dashboard.

## Decision

### 1. Four distinct layers with one-way authority

| Layer | Owner | Responsibility | Must NOT own |
| --- | --- | --- | --- |
| **Control Plane** | Trusted runner (`AgentManager`, `RuntimeRegistry`, `CommandBroker`, `AgentEventStore`, `AccountAdmissionService`) | Principal/project authorization, lifecycle, idempotency, generation fencing, canonical events, command receipts, budgets, audit, redaction | Provider-specific CLI flags or wire event parsers |
| **Runtime Adapter** | `CodingRuntimeAdapter` v1 (`apps/runner/src/agent-runtimes/`) | Versioned manifest & compatibility gate, capability discovery, health probe, non-interactive launch spec, NDJSON event mapping to canonical `AgentEvent`, cancellation & native session refs | Central auth policy, runner DB writes, unrelated credentials |
| **Execution Backend** | `AgentLauncher` / `WorkspaceService` (Docker today) | Container/process resources, filesystem/network isolation, process-tree termination | Runtime capability policy or billing logic |
| **Credential & Account Broker** | `RuntimeCredentialStore` + `AccountConnection` / `AccountPool` (`#397` / `#717`) | Encrypted write-only secrets (`SecretKeyring`, AAD `runtime_credential`), Personal/Team RBAC, grant generations, quota observations, read-only route preview | Arbitrary workspace Global Secret injection or subscription pooling |

### 2. Capability-driven orchestration (no runtime-name branching in core)

Shared control-plane modules (`RuntimeRegistry`, `CommandBroker`, MCP routers, BFF routes, and Dashboard views) inspect `RuntimeDescriptor` and `RuntimeCapabilities` rather than branching on runtime names (`claude-code`, `codex-cli`, `antigravity-cli`, etc.).

- `RuntimeIdSchema` is a validated opaque slug (`^[a-z][a-z0-9-]{1,63}$`), not a closed enum.
- `PiCodingRuntimeAdapter` (`pi-coding`, default) and `PiDurableRuntimeAdapter` (`pi-durable`, opt-in) wrap the existing `AgentRuntimeAdapter` paths without changing any Pi default, `agent_*` contract, or `network-none` invariant.
- Adding a third or fourth runtime (such as Google Antigravity CLI `agy` or a synthetic conformance adapter) requires only registering a versioned `CodingRuntimeAdapter` + compatibility manifest + fixture tests. A static CI conformance test guards shared control-plane core against runtime-name branches.
- Unsupported operations always fail closed with structured `NOT_SUPPORTED` / `UNSUPPORTED_CAPABILITY` errors and an explicit reason; capabilities are never simulated.

### 3. Truthful persistence, continuation, resume, and coverage semantics

Each `RuntimeDescriptor` reports four distinct boolean/capability flags that must never be conflated:

- `sessionPersisted`: whether conversation history can be stored across runs.
- `sessionContinuable`: whether a new run can replay/continue prior session context.
- `runResumable`: whether an interrupted run can resume unfinished engine work (true for `pi-durable`, false for `pi-coding`, capability-gated for native CLIs).
- `attemptRecoverable`: whether a crashed attempt can automatically recover in place (false unless proven safe without duplicating unknown effects).

Governance coverage (`traceCoverage`) is equally truthful:

- **Pi (`pi-coding`, `pi-durable`)**: `native: []`, `traceCoverage: 'full'`, `supportsNetworkNone: true`, `requiresVendorEgress: false`. Every tool call is mediated by the runner proxy and model traffic flows through `model-gateway`.
- **Managed CLIs (`claude-code`, `codex-cli`, `antigravity-cli`)**: execute native file/shell tools in-process, so `nativeToolExecution: true` and `traceCoverage: 'partial'`. Direct vendor API egress is required unless gateway-proxied; launching a managed CLI that requires vendor egress inside a `network-none` workspace **fails closed** (`NETWORK_PROFILE_INCOMPATIBLE`) instead of silently weakening `network-none`.
- Permission presets map to `review-only`, `workspace-write`, and `privileged-with-approval`; adapters **never** default to `--dangerously-skip-permissions` or `--yolo`.

### 4. Versioned compatibility, credentials, and quota truth

- Every managed CLI adapter pins `adapterApiVersion: 1`, supported CLI semver bounds (`minCliVersion` / `maxCliVersion`), `desiredVersion`, `resolvedVersion`, `lastKnownGoodVersion`, and provenance metadata. Incompatible versions fail closed before launch; upgrades never swap binaries beneath running sessions.
- Principal-scoped CLI credentials are stored encrypted via `SecretKeyring` with domain-separated AAD (`environmentId: 'runtime_credential'`), never in Global Secrets or `mcp-oauth-store`. Per-run ephemeral credential homes use mode `0700`, are wiped on exit, and secrets are registered in `output-redactor.ts`.
- API-key / official headless enterprise auth (Anthropic API key, OpenAI/Codex API key, Gemini API key / Google Cloud ADC) is first-class. Subscription/interactive browser login modes are explicitly gated (`unsupported` or `requires_authorization` with reason) unless provider terms and technical eligibility are verified for the actual deployment.
- Quota telemetry distinguishes `UNKNOWN` / stale observations from `0` or unlimited, separates provider limits (`QUOTA_EXHAUSTED`, `RATE_LIMITED`) from Cloud Harness spend caps (`BUDGET_EXHAUSTED`) and request errors (`REQUEST_INVALID`), honors strict pins and allowlist vs preference ordering, and forbids silent paid escalation or personal subscription rotation.

### 5. Canonical command receipts

All run control commands (`steer`, `followUp`, `cancel`) use one state machine (`RESERVED -> SENT -> ACKNOWLEDGED -> APPLIED | REJECTED | UNKNOWN`) keyed by `(agentId, generation, idempotencyKey)` and recording the acting principal. `SENT` never implies `APPLIED`, and unknown mutations are never replayed automatically.

## Consequences

- Existing Pi tests, `agent_spawn` defaults, `network-none` isolation, and Model Gateway spend accounting remain unchanged.
- Managed CLI runtimes (`claude-code`, `codex-cli`, `antigravity-cli`) plug into the same runner registry, command broker, event stream, and Dashboard views with explicit partial-coverage and network-boundary disclosure.
- Adding future runtimes does not widen central control-plane branching or duplicate persistence/auth stores.

## Adapter authoring checklist

To add a new managed CLI runtime:

1. Define a `CodingRuntimeAdapter` (`adapterApiVersion: 1`) with an explicit `RuntimeDescriptor`, `RuntimeCapabilities`, `RuntimeAuthCapability[]`, `RuntimeVersionPolicy`, and `RuntimeActionManifest`.
2. Pin compatible upstream CLI versions and parse machine-readable NDJSON output into canonical `AgentEvent` payloads with fixture tests.
3. Map permission presets without unsafe auto-approve defaults and register ephemeral credentials with `output-redactor.ts`.
4. Verify against the cross-runtime conformance suite (probe, version incompatibility fail-closed, `network-none` refusal, redaction, cancellation, and zero core branching).
