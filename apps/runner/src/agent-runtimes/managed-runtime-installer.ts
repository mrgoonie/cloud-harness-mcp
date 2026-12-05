import type { DatabaseSync } from 'node:sqlite';
import {
  HarnessError,
  ManagedRuntimeArtifactManifestSchema,
  ManagedRuntimeInstallRecordSchema,
  RuntimeIdSchema,
  type ManagedRuntimeArtifactManifest,
  type ManagedRuntimeInstallRecord,
  type ManagedRuntimeInstallSource,
  type ManagedRuntimeInstallState,
  type ManagedRuntimePlatform,
  type RuntimeId
} from '@cloud-harness/contracts';

const STRICT_SEMVER = /^([0-9]+)\.([0-9]+)\.([0-9]+)$/;

export type ParsedSemver = { major: number; minor: number; patch: number };

/** Parses strict `MAJOR.MINOR.PATCH` versions; pre-release/malformed versions fail closed (`null`). */
export function parseStrictSemver(version: string | null | undefined): ParsedSemver | null {
  if (!version) return null;
  const match = STRICT_SEMVER.exec(version.trim());
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3])
  };
}

export function compareSemver(a: ParsedSemver, b: ParsedSemver): number {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  return a.patch - b.patch;
}

/**
 * Checks whether `installedVersion` satisfies inclusive `[minVersion, maxVersion]` bounds.
 * Fails closed on null, malformed, pre-release, invalid/inverted bounds, or out-of-range versions.
 */
export function checkSemverCompatibility(
  installedVersion: string | null,
  minVersion: string | null,
  maxVersion: string | null
): { compatible: true; reason: null } | { compatible: false; reason: string } {
  const parsed = parseStrictSemver(installedVersion);
  if (!parsed) {
    return { compatible: false, reason: 'installed version is missing or not a supported stable semver release' };
  }
  let min: ParsedSemver | null = null;
  if (minVersion !== null) {
    min = parseStrictSemver(minVersion);
    if (!min) {
      return { compatible: false, reason: 'configured minimum CLI version bound is invalid; failing closed' };
    }
  }
  let max: ParsedSemver | null = null;
  if (maxVersion !== null) {
    max = parseStrictSemver(maxVersion);
    if (!max) {
      return { compatible: false, reason: 'configured maximum CLI version bound is invalid; failing closed' };
    }
  }
  if (min && max && compareSemver(min, max) > 0) {
    return { compatible: false, reason: 'configured CLI version bounds are inverted; failing closed' };
  }
  if (min && compareSemver(parsed, min) < 0) {
    return { compatible: false, reason: `installed version ${installedVersion} is below minimum supported ${minVersion}` };
  }
  if (max && compareSemver(parsed, max) > 0) {
    return { compatible: false, reason: `installed version ${installedVersion} exceeds maximum supported ${maxVersion}` };
  }
  return { compatible: true, reason: null };
}

export function initializeManagedRuntimeSchema(database: DatabaseSync): void {
  database.exec(`
    CREATE TABLE IF NOT EXISTS managed_runtime_installs (
      runtime_id TEXT PRIMARY KEY,
      state TEXT NOT NULL,
      desired_version TEXT,
      resolved_version TEXT,
      last_known_good_version TEXT,
      digest TEXT,
      provenance_verified INTEGER NOT NULL DEFAULT 0,
      install_source TEXT,
      installed_at INTEGER,
      last_verified_at INTEGER,
      last_error TEXT,
      updated_at INTEGER NOT NULL
    );
  `);
}

type InstallRow = {
  runtime_id: string;
  state: ManagedRuntimeInstallState;
  desired_version: string | null;
  resolved_version: string | null;
  last_known_good_version: string | null;
  digest: string | null;
  provenance_verified: number;
  install_source: ManagedRuntimeInstallSource | null;
  installed_at: number | null;
  last_verified_at: number | null;
  last_error: string | null;
  updated_at: number;
};

function toInstallRecord(row: InstallRow): ManagedRuntimeInstallRecord {
  return ManagedRuntimeInstallRecordSchema.parse({
    runtimeId: row.runtime_id,
    state: row.state,
    desiredVersion: row.desired_version,
    resolvedVersion: row.resolved_version,
    lastKnownGoodVersion: row.last_known_good_version,
    digest: row.digest,
    provenanceVerified: row.provenance_verified === 1,
    installSource: row.install_source,
    installedAt: row.installed_at === null ? null : new Date(row.installed_at).toISOString(),
    lastVerifiedAt: row.last_verified_at === null ? null : new Date(row.last_verified_at).toISOString(),
    lastError: row.last_error,
    updatedAt: new Date(row.updated_at).toISOString()
  });
}

export type ManagedRuntimeInstallExecutorResult = {
  ok: true;
  resolvedVersion: string;
  observedSha256: string | null;
} | {
  ok: false;
  error: string;
};

export interface ManagedRuntimeInstallExecutor {
  install(manifest: ManagedRuntimeArtifactManifest): Promise<ManagedRuntimeInstallExecutorResult>;
}

export type ManagedRuntimeVersionBounds = {
  minCliVersion: string | null;
  maxCliVersion: string | null;
};

/**
 * Runner-owned controller for curated managed CLI runtime installations, pinned upgrades,
 * SHA-256 provenance verification, and safe rollbacks (#397, #748, ADR 0011).
 *
 * Security & operational invariants:
 * - Only installs artifacts registered in the trusted curated manifest list (never arbitrary URLs/scripts).
 * - Rejects versions outside the adapter's pinned semver range and rejects resolvedVersion !== manifest.version.
 * - Refuses in-place upgrade or rollback while active sessions exist for that runtime (`CONFLICT`).
 * - Verifies SHA-256 digest when declared, recovers to `'failed'` on executor throw, and preserves
 *   `lastKnownGoodVersion` across failed upgrades and rollbacks.
 */
export class ManagedRuntimePackageManager {
  private readonly manifests = new Map<string, ManagedRuntimeArtifactManifest>();
  private readonly bounds = new Map<RuntimeId, ManagedRuntimeVersionBounds>();
  private readonly inFlight = new Set<RuntimeId>();
  private readonly now: () => number;

  constructor(
    private readonly database: DatabaseSync,
    private readonly executor: ManagedRuntimeInstallExecutor,
    private readonly activeSessionCount: (runtimeId: RuntimeId) => number = () => 0,
    options?: {
      manifests?: readonly ManagedRuntimeArtifactManifest[];
      bounds?: Readonly<Record<string, ManagedRuntimeVersionBounds>>;
      now?: () => number;
    }
  ) {
    initializeManagedRuntimeSchema(database);
    this.now = options?.now ?? Date.now;
    for (const [id, bound] of Object.entries(options?.bounds ?? {})) {
      this.setVersionBounds(id, bound);
    }
    for (const manifest of options?.manifests ?? []) {
      this.registerArtifact(manifest);
    }
  }

  setVersionBounds(runtimeId: string, bounds: ManagedRuntimeVersionBounds): void {
    const id = RuntimeIdSchema.parse(runtimeId);
    const min = bounds.minCliVersion === null ? null : parseStrictSemver(bounds.minCliVersion);
    if (bounds.minCliVersion !== null && !min) {
      throw new HarnessError('INVALID_INPUT', 'minCliVersion must be a valid stable MAJOR.MINOR.PATCH version', 400, false);
    }
    const max = bounds.maxCliVersion === null ? null : parseStrictSemver(bounds.maxCliVersion);
    if (bounds.maxCliVersion !== null && !max) {
      throw new HarnessError('INVALID_INPUT', 'maxCliVersion must be a valid stable MAJOR.MINOR.PATCH version', 400, false);
    }
    if (min && max && compareSemver(min, max) > 0) {
      throw new HarnessError('INVALID_INPUT', 'minCliVersion must not exceed maxCliVersion', 400, false);
    }
    this.bounds.set(id, bounds);
  }

  registerArtifact(raw: ManagedRuntimeArtifactManifest): void {
    const manifest = ManagedRuntimeArtifactManifestSchema.parse(raw);
    const key = `${manifest.runtimeId}|${manifest.platform}|${manifest.version}`;
    if (this.manifests.has(key)) {
      throw new HarnessError('CONFLICT', `artifact manifest for ${manifest.runtimeId}@${manifest.version} (${manifest.platform}) is already registered`, 409, false);
    }
    this.manifests.set(key, manifest);
  }

  findArtifact(runtimeId: string, platform: ManagedRuntimePlatform, version: string): ManagedRuntimeArtifactManifest | undefined {
    const parsed = RuntimeIdSchema.safeParse(runtimeId);
    if (!parsed.success) return undefined;
    return this.manifests.get(`${parsed.data}|${platform}|${version}`);
  }

  listArtifacts(runtimeId: string, platform?: ManagedRuntimePlatform): ManagedRuntimeArtifactManifest[] {
    const parsed = RuntimeIdSchema.safeParse(runtimeId);
    if (!parsed.success) return [];
    const results: ManagedRuntimeArtifactManifest[] = [];
    for (const manifest of this.manifests.values()) {
      if (manifest.runtimeId !== parsed.data) continue;
      if (platform && manifest.platform !== platform) continue;
      results.push(manifest);
    }
    return results;
  }

  getRecord(runtimeId: string): ManagedRuntimeInstallRecord | null {
    const parsed = RuntimeIdSchema.safeParse(runtimeId);
    if (!parsed.success) return null;
    const row = this.database.prepare(`
      SELECT runtime_id, state, desired_version, resolved_version, last_known_good_version,
             digest, provenance_verified, install_source, installed_at, last_verified_at,
             last_error, updated_at
      FROM managed_runtime_installs
      WHERE runtime_id = ?
    `).get(parsed.data) as InstallRow | undefined;
    return row ? toInstallRecord(row) : null;
  }

  listRecords(): ManagedRuntimeInstallRecord[] {
    const rows = this.database.prepare(`
      SELECT runtime_id, state, desired_version, resolved_version, last_known_good_version,
             digest, provenance_verified, install_source, installed_at, last_verified_at,
             last_error, updated_at
      FROM managed_runtime_installs
      ORDER BY runtime_id ASC
    `).all() as InstallRow[];
    return rows.map(toInstallRecord);
  }

  async installOrUpgrade(input: {
    runtimeId: string;
    platform: ManagedRuntimePlatform;
    version: string;
  }): Promise<ManagedRuntimeInstallRecord> {
    return await this.runInstall(input, { isRollback: false });
  }

  async rollback(input: {
    runtimeId: string;
    platform: ManagedRuntimePlatform;
  }): Promise<ManagedRuntimeInstallRecord> {
    const runtimeId = RuntimeIdSchema.parse(input.runtimeId);
    const current = this.getRecord(runtimeId);
    if (!current || !current.lastKnownGoodVersion) {
      throw new HarnessError('NOT_FOUND', `no last known good version is recorded for runtime "${runtimeId}"`, 404, false);
    }
    if (this.activeSessionCount(runtimeId) > 0) {
      throw new HarnessError(
        'CONFLICT',
        `cannot roll back runtime "${runtimeId}" while active sessions are running`,
        409,
        true
      );
    }
    return await this.runInstall(
      { runtimeId, platform: input.platform, version: current.lastKnownGoodVersion },
      { isRollback: true, pinnedLastKnownGood: current.lastKnownGoodVersion }
    );
  }

  private async runInstall(
    input: { runtimeId: string; platform: ManagedRuntimePlatform; version: string },
    mode: { isRollback: boolean; pinnedLastKnownGood?: string }
  ): Promise<ManagedRuntimeInstallRecord> {
    const runtimeId = RuntimeIdSchema.parse(input.runtimeId);
    const manifest = this.findArtifact(runtimeId, input.platform, input.version);
    if (!manifest) {
      throw new HarnessError(
        'NOT_FOUND',
        `no curated artifact manifest is approved for runtime "${runtimeId}" on "${input.platform}"`,
        404,
        false
      );
    }

    const bound = this.bounds.get(runtimeId);
    if (bound) {
      const check = checkSemverCompatibility(manifest.version, bound.minCliVersion, bound.maxCliVersion);
      if (!check.compatible) {
        throw new HarnessError('INVALID_INPUT', check.reason, 400, false);
      }
    }

    if (this.activeSessionCount(runtimeId) > 0) {
      throw new HarnessError(
        'CONFLICT',
        `cannot ${mode.isRollback ? 'roll back' : 'install or upgrade'} runtime "${runtimeId}" while active sessions are running`,
        409,
        true
      );
    }

    if (this.inFlight.has(runtimeId)) {
      throw new HarnessError('CONFLICT', `an installation job for runtime "${runtimeId}" is already in progress`, 409, true);
    }

    this.inFlight.add(runtimeId);
    const existing = this.getRecord(runtimeId);
    const previousResolved = existing?.resolvedVersion ?? null;
    const previousLastKnownGood = mode.pinnedLastKnownGood ?? existing?.lastKnownGoodVersion ?? previousResolved;
    const startingState: ManagedRuntimeInstallState = mode.isRollback
      ? 'rollback_pending'
      : (previousResolved ? 'updating' : 'installing');
    const startTs = this.now();

    this.upsertRow({
      runtime_id: runtimeId,
      state: startingState,
      desired_version: manifest.version,
      resolved_version: previousResolved,
      last_known_good_version: previousLastKnownGood,
      digest: existing?.digest ?? null,
      provenance_verified: existing?.provenanceVerified ? 1 : 0,
      install_source: existing?.installSource ?? manifest.installSource,
      installed_at: existing?.installedAt ? Date.parse(existing.installedAt) : null,
      last_verified_at: existing?.lastVerifiedAt ? Date.parse(existing.lastVerifiedAt) : null,
      last_error: null,
      updated_at: startTs
    });

    try {
      let result: ManagedRuntimeInstallExecutorResult;
      try {
        result = await this.executor.install(manifest);
      } catch {
        const failTs = this.now();
        const safeReason = 'managed runtime installer encountered an unexpected failure';
        this.recordFailure(runtimeId, manifest, existing, previousResolved, previousLastKnownGood, safeReason, failTs);
        throw new HarnessError('UNAVAILABLE', safeReason, 503, true);
      }

      const endTs = this.now();
      if (!result.ok) {
        const safeReason = 'managed runtime installation failed';
        this.recordFailure(runtimeId, manifest, existing, previousResolved, previousLastKnownGood, safeReason, endTs);
        throw new HarnessError('UNAVAILABLE', safeReason, 503, true);
      }

      if (!parseStrictSemver(result.resolvedVersion) || result.resolvedVersion !== manifest.version) {
        const reason = `resolved version does not match pinned manifest version ${manifest.version}`;
        this.recordFailure(runtimeId, manifest, existing, previousResolved, previousLastKnownGood, reason, endTs);
        throw new HarnessError('CONFLICT', reason, 409, false);
      }

      if (bound) {
        const resolvedCheck = checkSemverCompatibility(result.resolvedVersion, bound.minCliVersion, bound.maxCliVersion);
        if (!resolvedCheck.compatible) {
          this.recordFailure(runtimeId, manifest, existing, previousResolved, previousLastKnownGood, resolvedCheck.reason, endTs);
          throw new HarnessError('INVALID_INPUT', resolvedCheck.reason, 400, false);
        }
      }

      if (manifest.sha256 !== null && result.observedSha256 !== manifest.sha256) {
        const reason = 'artifact SHA-256 digest mismatch; refusing unverified binary';
        this.recordFailure(runtimeId, manifest, existing, previousResolved, previousLastKnownGood, reason, endTs);
        throw new HarnessError('CONFLICT', reason, 409, false);
      }

      // On rollback, preserve the restored known-good version rather than recording the broken version as lastKnownGood.
      const nextLastKnownGood = mode.isRollback
        ? result.resolvedVersion
        : (previousResolved && previousResolved !== result.resolvedVersion
            ? previousResolved
            : (previousLastKnownGood ?? result.resolvedVersion));

      this.upsertRow({
        runtime_id: runtimeId,
        state: 'installed',
        desired_version: manifest.version,
        resolved_version: result.resolvedVersion,
        last_known_good_version: nextLastKnownGood,
        digest: manifest.sha256,
        provenance_verified: manifest.provenanceVerified ? 1 : 0,
        install_source: manifest.installSource,
        installed_at: endTs,
        last_verified_at: endTs,
        last_error: null,
        updated_at: endTs
      });

      return this.getRecord(runtimeId)!;
    } finally {
      this.inFlight.delete(runtimeId);
    }
  }

  private recordFailure(
    runtimeId: RuntimeId,
    manifest: ManagedRuntimeArtifactManifest,
    existing: ManagedRuntimeInstallRecord | null,
    previousResolved: string | null,
    previousLastKnownGood: string | null,
    reason: string,
    now: number
  ): void {
    this.upsertRow({
      runtime_id: runtimeId,
      state: 'failed',
      desired_version: manifest.version,
      resolved_version: previousResolved,
      last_known_good_version: previousLastKnownGood,
      digest: existing?.digest ?? null,
      provenance_verified: existing?.provenanceVerified ? 1 : 0,
      install_source: existing?.installSource ?? manifest.installSource,
      installed_at: existing?.installedAt ? Date.parse(existing.installedAt) : null,
      last_verified_at: existing?.lastVerifiedAt ? Date.parse(existing.lastVerifiedAt) : null,
      last_error: reason.slice(0, 500),
      updated_at: now
    });
  }

  private upsertRow(row: InstallRow): void {
    this.database.prepare(`
      INSERT INTO managed_runtime_installs (
        runtime_id, state, desired_version, resolved_version, last_known_good_version,
        digest, provenance_verified, install_source, installed_at, last_verified_at,
        last_error, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(runtime_id) DO UPDATE SET
        state = excluded.state,
        desired_version = excluded.desired_version,
        resolved_version = excluded.resolved_version,
        last_known_good_version = excluded.last_known_good_version,
        digest = excluded.digest,
        provenance_verified = excluded.provenance_verified,
        install_source = excluded.install_source,
        installed_at = excluded.installed_at,
        last_verified_at = excluded.last_verified_at,
        last_error = excluded.last_error,
        updated_at = excluded.updated_at
    `).run(
      row.runtime_id,
      row.state,
      row.desired_version,
      row.resolved_version,
      row.last_known_good_version,
      row.digest,
      row.provenance_verified,
      row.install_source,
      row.installed_at,
      row.last_verified_at,
      row.last_error,
      row.updated_at
    );
  }
}
