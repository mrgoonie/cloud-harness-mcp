import { randomBytes } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import {
  AccountConnectionInputSchema,
  AccountConnectionPublicSchema,
  AccountPoolInputSchema,
  AccountPoolSchema,
  HarnessError,
  QuotaObservationInputSchema,
  QuotaObservationSchema,
  RuntimeAccountIdSchema,
  RuntimeAccountPoolIdSchema,
  type AccountConnectionInput,
  type AccountConnectionPublic,
  type AccountDataResidency,
  type AccountOrganizationId,
  type AccountOwnership,
  type AccountPool,
  type AccountPoolInput,
  type AccountProjectId,
  type AccountStatus,
  type ModelProviderKind,
  type QuotaConfidence,
  type QuotaFreshness,
  type QuotaObservation,
  type QuotaObservationInput,
  type QuotaObservationScope,
  type QuotaSource,
  type QuotaWindowType,
  type RuntimeAccountId,
  type RuntimeAccountPoolId,
  type RuntimeAuthMethodKind,
  type RuntimeBillingClass,
  type RuntimeId,
  type WorkspaceId
} from '@cloud-harness/contracts';

/**
 * Caller identity & organization membership context passed into account store and admission calls.
 * Personal accounts are isolated strictly by `principalId`; org admins never gain visibility or
 * control over another principal's personal accounts.
 */
export type AccountActorContext = {
  principalId: string;
  organizationAdminIds?: readonly AccountOrganizationId[] | undefined;
  organizationMemberIds?: readonly AccountOrganizationId[] | undefined;
};

/** Runner-internal account record including owner & member-grant lists (never returned raw to clients). */
export type InternalAccountRecord = AccountConnectionPublic & {
  ownerPrincipalId: string;
  allowedMemberPrincipalIds: readonly string[];
};

const ACCOUNT_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS runtime_accounts (
  account_id TEXT PRIMARY KEY,
  owner_principal_id TEXT NOT NULL,
  label TEXT NOT NULL,
  provider TEXT NOT NULL,
  runtime_id TEXT,
  ownership TEXT NOT NULL,
  organization_id TEXT,
  allowed_member_principals_json TEXT NOT NULL,
  allowed_projects_json TEXT NOT NULL,
  allowed_workspaces_json TEXT NOT NULL,
  auth_method TEXT NOT NULL,
  billing_class TEXT NOT NULL,
  data_residency TEXT NOT NULL,
  status TEXT NOT NULL,
  grant_generation INTEGER NOT NULL,
  credential_ref TEXT NOT NULL,
  last_verified_at TEXT,
  cooldown_until TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runtime_accounts_owner
  ON runtime_accounts (owner_principal_id, ownership);

CREATE INDEX IF NOT EXISTS idx_runtime_accounts_org
  ON runtime_accounts (organization_id, ownership);

CREATE TABLE IF NOT EXISTS runtime_account_pools (
  pool_id TEXT PRIMARY KEY,
  owner_principal_id TEXT NOT NULL,
  label TEXT NOT NULL,
  ownership TEXT NOT NULL,
  organization_id TEXT,
  allowed_accounts_json TEXT NOT NULL,
  preferred_accounts_json TEXT NOT NULL,
  pinned_account_id TEXT,
  billing_policy_json TEXT NOT NULL,
  compatibility_json TEXT NOT NULL,
  generation INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runtime_account_pools_owner
  ON runtime_account_pools (owner_principal_id, ownership);

CREATE TABLE IF NOT EXISTS runtime_quota_observations (
  observation_id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  model_id TEXT,
  window_type TEXT NOT NULL,
  used INTEGER,
  limit_value INTEGER,
  remaining INTEGER,
  reset_at TEXT,
  observed_at TEXT NOT NULL,
  ttl_seconds INTEGER NOT NULL,
  confidence TEXT NOT NULL,
  source TEXT NOT NULL,
  FOREIGN KEY (account_id) REFERENCES runtime_accounts(account_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_runtime_quota_account_observed
  ON runtime_quota_observations (account_id, observed_at DESC);
`;

type AccountRow = {
  account_id: string;
  owner_principal_id: string;
  label: string;
  provider: string;
  runtime_id: string | null;
  ownership: string;
  organization_id: string | null;
  allowed_member_principals_json: string;
  allowed_projects_json: string;
  allowed_workspaces_json: string;
  auth_method: string;
  billing_class: string;
  data_residency: string;
  status: string;
  grant_generation: number;
  credential_ref: string;
  last_verified_at: string | null;
  cooldown_until: string | null;
  created_at: string;
  updated_at: string;
};

type PoolRow = {
  pool_id: string;
  owner_principal_id: string;
  label: string;
  ownership: string;
  organization_id: string | null;
  allowed_accounts_json: string;
  preferred_accounts_json: string;
  pinned_account_id: string | null;
  billing_policy_json: string;
  compatibility_json: string;
  generation: number;
  created_at: string;
  updated_at: string;
};

type QuotaRow = {
  observation_id: string;
  account_id: string;
  scope: string;
  model_id: string | null;
  window_type: string;
  used: number | null;
  limit_value: number | null;
  remaining: number | null;
  reset_at: string | null;
  observed_at: string;
  ttl_seconds: number;
  confidence: string;
  source: string;
};

function isOrgAdmin(actor: AccountActorContext, orgId: AccountOrganizationId | null): boolean {
  return orgId !== null && Boolean(actor.organizationAdminIds?.includes(orgId));
}

function isOrgMemberOrAdmin(actor: AccountActorContext, orgId: AccountOrganizationId | null): boolean {
  if (orgId === null) return false;
  return isOrgAdmin(actor, orgId) || Boolean(actor.organizationMemberIds?.includes(orgId));
}

function assertValidPrincipalId(principalId: string): void {
  if (principalId.trim().length === 0 || principalId.length > 128) {
    throw new HarnessError('INVALID_INPUT', 'principalId must be a non-empty string up to 128 characters', 400, false);
  }
}

function runInTransaction<T>(db: DatabaseSync, fn: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // Ignore rollback errors if transaction already aborted.
    }
    throw error;
  }
}

function rowToInternalAccount(row: AccountRow): InternalAccountRecord {
  const publicView = AccountConnectionPublicSchema.parse({
    accountId: row.account_id,
    label: row.label,
    provider: row.provider as ModelProviderKind,
    runtimeId: row.runtime_id as RuntimeId | null,
    ownership: row.ownership as AccountOwnership,
    organizationId: row.organization_id as AccountOrganizationId | null,
    allowedProjectIds: JSON.parse(row.allowed_projects_json) as AccountProjectId[],
    allowedWorkspaceIds: JSON.parse(row.allowed_workspaces_json) as WorkspaceId[],
    authMethod: row.auth_method as RuntimeAuthMethodKind,
    billingClass: row.billing_class as RuntimeBillingClass,
    dataResidency: row.data_residency as AccountDataResidency,
    status: row.status as AccountStatus,
    grantGeneration: row.grant_generation,
    credentialRef: row.credential_ref,
    lastVerifiedAt: row.last_verified_at,
    cooldownUntil: row.cooldown_until,
    createdAt: row.created_at,
    updatedAt: row.updated_at
  });
  return {
    ...publicView,
    ownerPrincipalId: row.owner_principal_id,
    allowedMemberPrincipalIds: JSON.parse(row.allowed_member_principals_json) as string[]
  };
}

function toPublicAccount(record: InternalAccountRecord): AccountConnectionPublic {
  const { ownerPrincipalId: _owner, allowedMemberPrincipalIds: _members, ...pub } = record;
  void _owner;
  void _members;
  return AccountConnectionPublicSchema.parse(pub);
}

function rowToPool(row: PoolRow): AccountPool {
  return AccountPoolSchema.parse({
    poolId: row.pool_id,
    label: row.label,
    ownership: row.ownership as AccountOwnership,
    organizationId: row.organization_id as AccountOrganizationId | null,
    allowedAccountIds: JSON.parse(row.allowed_accounts_json) as RuntimeAccountId[],
    preferredAccountIds: JSON.parse(row.preferred_accounts_json) as RuntimeAccountId[],
    pinnedAccountId: row.pinned_account_id as RuntimeAccountId | null,
    billingPolicy: JSON.parse(row.billing_policy_json) as AccountPool['billingPolicy'],
    compatibility: JSON.parse(row.compatibility_json) as AccountPool['compatibility'],
    generation: row.generation,
    createdAt: row.created_at,
    updatedAt: row.updated_at
  });
}

function rowToQuotaObservation(row: QuotaRow, nowMs: number): QuotaObservation {
  const observedMs = Date.parse(row.observed_at);
  const hasMeasurements = row.used !== null || row.limit_value !== null || row.remaining !== null;
  let freshness: QuotaFreshness;
  if (!hasMeasurements || row.source === 'unknown' || row.confidence === 'unknown') {
    freshness = 'unknown';
  } else if (Number.isNaN(observedMs) || nowMs - observedMs > row.ttl_seconds * 1_000) {
    freshness = 'stale';
  } else {
    freshness = 'fresh';
  }

  return QuotaObservationSchema.parse({
    observationId: row.observation_id,
    accountId: row.account_id,
    scope: row.scope as QuotaObservationScope,
    modelId: row.model_id,
    windowType: row.window_type as QuotaWindowType,
    used: freshness === 'unknown' ? null : row.used,
    limit: freshness === 'unknown' ? null : row.limit_value,
    remaining: freshness === 'unknown' ? null : row.remaining,
    resetAt: row.reset_at,
    observedAt: row.observed_at,
    ttlSeconds: row.ttl_seconds,
    freshness,
    confidence: row.confidence as QuotaConfidence,
    source: row.source as QuotaSource
  });
}

/**
 * Checks whether `actor` is allowed to read/use `account`.
 * Enforces strict personal isolation: team/org admins CANNOT inspect or use another
 * member's personal account.
 */
export function canActorAccessAccount(
  actor: AccountActorContext,
  account: InternalAccountRecord,
  scope?: {
    projectId?: AccountProjectId | undefined;
    workspaceId?: WorkspaceId | undefined;
    requireScopeMatch?: boolean | undefined;
  }
): { allowed: boolean; reason: string | null } {
  if (account.ownership === 'personal') {
    if (account.ownerPrincipalId !== actor.principalId) {
      return { allowed: false, reason: 'account is unavailable or not authorized' };
    }
  } else {
    if (!isOrgMemberOrAdmin(actor, account.organizationId)) {
      return { allowed: false, reason: 'caller is not a member of the owning organization' };
    }
    const admin = isOrgAdmin(actor, account.organizationId);
    const explicitlyGranted = account.allowedMemberPrincipalIds.includes(actor.principalId);
    if (!admin && !explicitlyGranted) {
      return { allowed: false, reason: 'caller has no explicit grant for this organization account' };
    }
  }

  if (account.allowedProjectIds.length > 0) {
    if (scope?.projectId) {
      if (!account.allowedProjectIds.includes(scope.projectId)) {
        return { allowed: false, reason: 'account is not permitted for the requested project' };
      }
    } else if (scope?.requireScopeMatch) {
      return { allowed: false, reason: 'account requires an explicit allowed projectId scope' };
    }
  }
  if (account.allowedWorkspaceIds.length > 0) {
    if (scope?.workspaceId) {
      if (!account.allowedWorkspaceIds.includes(scope.workspaceId)) {
        return { allowed: false, reason: 'account is not permitted for the requested workspace' };
      }
    } else if (scope?.requireScopeMatch) {
      return { allowed: false, reason: 'account requires an explicit allowed workspaceId scope' };
    }
  }
  return { allowed: true, reason: null };
}

/**
 * Checks whether `actor` is allowed to administer (modify/revoke/grant) `account`.
 */
export function canActorManageAccount(actor: AccountActorContext, account: InternalAccountRecord): boolean {
  if (account.ownership === 'personal') {
    return account.ownerPrincipalId === actor.principalId;
  }
  return isOrgAdmin(actor, account.organizationId);
}

/**
 * Additive SQLite store for self-hosted Personal / Team runtime accounts, opt-in API
 * pools, and quota observations (#717). Never stores raw secrets.
 */
export class RuntimeAccountStore {
  constructor(private readonly db: DatabaseSync) {
    this.db.exec(ACCOUNT_SCHEMA_SQL);
  }

  createAccount(actor: AccountActorContext, rawInput: AccountConnectionInput, now = new Date()): AccountConnectionPublic {
    assertValidPrincipalId(actor.principalId);
    const input = AccountConnectionInputSchema.parse(rawInput);

    if (input.ownership === 'organization' && !isOrgAdmin(actor, input.organizationId ?? null)) {
      throw new HarnessError('FORBIDDEN', 'only organization admins can create organization accounts', 403, false);
    }

    const accountId = `acct_${randomBytes(12).toString('hex')}`;
    const nowIso = now.toISOString();
    const allowedMembers = input.ownership === 'organization'
      ? [...new Set(input.allowedMemberPrincipalIds ?? [])]
      : [];

    return runInTransaction(this.db, () => {
      this.db.prepare(`
        INSERT INTO runtime_accounts (
          account_id, owner_principal_id, label, provider, runtime_id, ownership, organization_id,
          allowed_member_principals_json, allowed_projects_json, allowed_workspaces_json,
          auth_method, billing_class, data_residency, status, grant_generation, credential_ref,
          last_verified_at, cooldown_until, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        accountId,
        actor.principalId,
        input.label,
        input.provider,
        input.runtimeId ?? null,
        input.ownership,
        input.organizationId ?? null,
        JSON.stringify(allowedMembers),
        JSON.stringify(input.allowedProjectIds ?? []),
        JSON.stringify(input.allowedWorkspaceIds ?? []),
        input.authMethod,
        input.billingClass,
        input.dataResidency ?? 'any',
        'active',
        1,
        input.credentialRef,
        null,
        null,
        nowIso,
        nowIso
      );

      const created = this.getInternalAccountById(accountId);
      if (!created) throw new HarnessError('INTERNAL_ERROR', 'failed to load created runtime account', 500, false);
      return toPublicAccount(created);
    });
  }

  getInternalAccountById(accountId: RuntimeAccountId): InternalAccountRecord | null {
    const parsedId = RuntimeAccountIdSchema.safeParse(accountId);
    if (!parsedId.success) return null;
    const row = this.db.prepare('SELECT * FROM runtime_accounts WHERE account_id = ?').get(parsedId.data) as AccountRow | undefined;
    return row ? rowToInternalAccount(row) : null;
  }

  getAccount(actor: AccountActorContext, accountId: RuntimeAccountId): AccountConnectionPublic {
    assertValidPrincipalId(actor.principalId);
    const parsedId = RuntimeAccountIdSchema.safeParse(accountId);
    if (!parsedId.success) {
      throw new HarnessError('INVALID_INPUT', 'invalid runtime account identifier', 400, false);
    }
    const record = this.getInternalAccountById(parsedId.data);
    if (!record) {
      throw new HarnessError('NOT_FOUND', 'runtime account not found', 404, false);
    }
    const access = canActorAccessAccount(actor, record);
    if (!access.allowed) {
      // Do not reveal existence of another principal's personal account.
      if (record.ownership === 'personal') {
        throw new HarnessError('NOT_FOUND', 'runtime account not found', 404, false);
      }
      throw new HarnessError('FORBIDDEN', access.reason ?? 'access denied', 403, false);
    }
    return toPublicAccount(record);
  }

  listVisibleAccounts(actor: AccountActorContext): AccountConnectionPublic[] {
    assertValidPrincipalId(actor.principalId);
    const rows = this.db.prepare('SELECT * FROM runtime_accounts ORDER BY created_at ASC, account_id ASC').all() as AccountRow[];
    const visible: AccountConnectionPublic[] = [];
    for (const row of rows) {
      const record = rowToInternalAccount(row);
      if (canActorAccessAccount(actor, record).allowed) {
        visible.push(toPublicAccount(record));
      }
    }
    return visible;
  }

  updateAccountStatus(
    actor: AccountActorContext,
    accountId: RuntimeAccountId,
    status: AccountStatus,
    options?: { cooldownUntil?: string | null; now?: Date }
  ): AccountConnectionPublic {
    assertValidPrincipalId(actor.principalId);
    const parsedId = RuntimeAccountIdSchema.safeParse(accountId);
    if (!parsedId.success) {
      throw new HarnessError('INVALID_INPUT', 'invalid runtime account identifier', 400, false);
    }
    return runInTransaction(this.db, () => {
      const existing = this.getInternalAccountById(parsedId.data);
      if (!existing) throw new HarnessError('NOT_FOUND', 'runtime account not found', 404, false);
      if (!canActorManageAccount(actor, existing)) {
        if (existing.ownership === 'personal') {
          throw new HarnessError('NOT_FOUND', 'runtime account not found', 404, false);
        }
        throw new HarnessError('FORBIDDEN', 'caller is not authorized to modify this runtime account', 403, false);
      }
      const nowIso = (options?.now ?? new Date()).toISOString();
      const nextGen = existing.grantGeneration + 1;
      const cooldownUntil = options?.cooldownUntil !== undefined ? options.cooldownUntil : existing.cooldownUntil;
      this.db.prepare(`
        UPDATE runtime_accounts
        SET status = ?, cooldown_until = ?, grant_generation = ?, updated_at = ?
        WHERE account_id = ?
      `).run(status, cooldownUntil, nextGen, nowIso, existing.accountId);

      const updated = this.getInternalAccountById(existing.accountId)!;
      return toPublicAccount(updated);
    });
  }

  /**
   * Internal health mutation triggered only by classified account-health failures.
   * Enforces monotonic severity so a delayed transient cooldown (`429`/`503`) can never
   * downgrade or re-admit a `revoked`, `disabled`, `auth_required`, or permanently `exhausted` account.
   */
  applyHealthState(
    accountId: RuntimeAccountId,
    status: AccountStatus,
    cooldownUntil: string | null,
    now = new Date()
  ): void {
    const parsedId = RuntimeAccountIdSchema.safeParse(accountId);
    if (!parsedId.success) return;
    runInTransaction(this.db, () => {
      const existing = this.getInternalAccountById(parsedId.data);
      if (!existing) return;
      if (existing.status === 'revoked' || existing.status === 'disabled') return;
      if (existing.status === 'auth_required' && status !== 'revoked') return;

      const nowMs = now.getTime();
      const existingPermanentExhausted = existing.status === 'exhausted' && existing.cooldownUntil === null;
      if (existingPermanentExhausted && status !== 'revoked' && status !== 'auth_required') return;

      const existingTimedExhaustedActive =
        existing.status === 'exhausted' &&
        existing.cooldownUntil !== null &&
        Date.parse(existing.cooldownUntil) > nowMs;
      if (existingTimedExhaustedActive && status === 'cooldown') return;

      let effectiveCooldownUntil = cooldownUntil;
      if (
        (status === 'cooldown' || status === 'exhausted') &&
        existing.status === status &&
        existing.cooldownUntil !== null &&
        cooldownUntil !== null
      ) {
        const existingMs = Date.parse(existing.cooldownUntil);
        const nextMs = Date.parse(cooldownUntil);
        if (!Number.isNaN(existingMs) && !Number.isNaN(nextMs) && existingMs > nextMs) {
          effectiveCooldownUntil = existing.cooldownUntil;
        }
      }

      this.db.prepare(`
        UPDATE runtime_accounts
        SET status = ?, cooldown_until = ?, updated_at = ?
        WHERE account_id = ?
      `).run(status, effectiveCooldownUntil, now.toISOString(), existing.accountId);
    });
  }

  createPool(actor: AccountActorContext, rawInput: AccountPoolInput, now = new Date()): AccountPool {
    assertValidPrincipalId(actor.principalId);
    const input = AccountPoolInputSchema.parse(rawInput);

    if (input.ownership === 'organization' && !isOrgAdmin(actor, input.organizationId)) {
      throw new HarnessError('FORBIDDEN', 'only organization admins can create organization account pools', 403, false);
    }

    return runInTransaction(this.db, () => {
      for (const accountId of input.allowedAccountIds) {
        const account = this.getInternalAccountById(accountId);
        if (!account) {
          throw new HarnessError('NOT_FOUND', `account "${accountId}" not found`, 404, false);
        }
        // Hide foreign personal accounts as 404 to prevent existence disclosure.
        if (account.ownership === 'personal' && account.ownerPrincipalId !== actor.principalId) {
          throw new HarnessError('NOT_FOUND', `account "${accountId}" not found`, 404, false);
        }
        if (!canActorAccessAccount(actor, account).allowed) {
          throw new HarnessError('FORBIDDEN', `caller cannot include account "${accountId}" in a pool`, 403, false);
        }
        // Invariant: pools NEVER pool or rotate personal subscription accounts.
        if (account.billingClass === 'subscription') {
          throw new HarnessError(
            'FORBIDDEN',
            'personal subscription accounts cannot be pooled or rotated; use a single direct account connection instead',
            403,
            false
          );
        }
        // Reciprocal ownership isolation between personal and organization pools.
        if (input.ownership === 'personal') {
          if (account.ownership !== 'personal' || account.ownerPrincipalId !== actor.principalId) {
            throw new HarnessError(
              'FORBIDDEN',
              'personal pools may only reference personal accounts owned by the caller',
              403,
              false
            );
          }
        } else if (account.ownership !== 'organization' || account.organizationId !== input.organizationId) {
          throw new HarnessError(
            'FORBIDDEN',
            'organization pools may only reference accounts owned by the same organization',
            403,
            false
          );
        }
        if (!input.compatibility.providers.includes(account.provider)) {
          throw new HarnessError(
            'INVALID_INPUT',
            `account "${accountId}" provider "${account.provider}" is outside pool compatibility.providers`,
            400,
            false
          );
        }
      }

      const poolId = `pool_${randomBytes(12).toString('hex')}`;
      const nowIso = now.toISOString();
      this.db.prepare(`
        INSERT INTO runtime_account_pools (
          pool_id, owner_principal_id, label, ownership, organization_id,
          allowed_accounts_json, preferred_accounts_json, pinned_account_id,
          billing_policy_json, compatibility_json, generation, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        poolId,
        actor.principalId,
        input.label,
        input.ownership,
        input.organizationId,
        JSON.stringify(input.allowedAccountIds),
        JSON.stringify(input.preferredAccountIds),
        input.pinnedAccountId,
        JSON.stringify(input.billingPolicy),
        JSON.stringify(input.compatibility),
        1,
        nowIso,
        nowIso
      );

      const created = this.getInternalPoolById(poolId);
      if (!created) throw new HarnessError('INTERNAL_ERROR', 'failed to load created account pool', 500, false);
      return created.pool;
    });
  }

  getInternalPoolById(poolId: RuntimeAccountPoolId): { pool: AccountPool; ownerPrincipalId: string } | null {
    const parsedId = RuntimeAccountPoolIdSchema.safeParse(poolId);
    if (!parsedId.success) return null;
    const row = this.db.prepare('SELECT * FROM runtime_account_pools WHERE pool_id = ?').get(parsedId.data) as PoolRow | undefined;
    if (!row) return null;
    return { pool: rowToPool(row), ownerPrincipalId: row.owner_principal_id };
  }

  getPool(actor: AccountActorContext, poolId: RuntimeAccountPoolId): AccountPool {
    assertValidPrincipalId(actor.principalId);
    const found = this.getInternalPoolById(poolId);
    if (!found) {
      throw new HarnessError('NOT_FOUND', 'account pool not found', 404, false);
    }
    if (found.pool.ownership === 'personal' && found.ownerPrincipalId !== actor.principalId) {
      throw new HarnessError('NOT_FOUND', 'account pool not found', 404, false);
    }
    if (found.pool.ownership === 'organization' && !isOrgMemberOrAdmin(actor, found.pool.organizationId)) {
      throw new HarnessError('FORBIDDEN', 'caller is not a member of the pool organization', 403, false);
    }
    return found.pool;
  }

  recordQuotaObservation(actor: AccountActorContext, rawInput: QuotaObservationInput, now = new Date()): QuotaObservation {
    assertValidPrincipalId(actor.principalId);
    const input = QuotaObservationInputSchema.parse(rawInput);
    const account = this.getInternalAccountById(input.accountId);
    if (!account) {
      throw new HarnessError('NOT_FOUND', 'runtime account not found', 404, false);
    }
    if (!canActorManageAccount(actor, account)) {
      if (account.ownership === 'personal') {
        throw new HarnessError('NOT_FOUND', 'runtime account not found', 404, false);
      }
      throw new HarnessError('FORBIDDEN', 'only account owners or organization admins can record quota observations', 403, false);
    }
    return this.insertQuotaObservation(input, now);
  }

  /** Trusted runner-internal telemetry ingestion (e.g., from provider response headers). */
  recordSystemQuotaObservation(rawInput: QuotaObservationInput, now = new Date()): QuotaObservation {
    const input = QuotaObservationInputSchema.parse(rawInput);
    const account = this.getInternalAccountById(input.accountId);
    if (!account) {
      throw new HarnessError('NOT_FOUND', 'runtime account not found', 404, false);
    }
    return this.insertQuotaObservation(input, now);
  }

  private insertQuotaObservation(input: QuotaObservationInput, now: Date): QuotaObservation {
    const observationId = `qobs_${randomBytes(12).toString('hex')}`;
    const observedAt = now.toISOString();
    this.db.prepare(`
      INSERT INTO runtime_quota_observations (
        observation_id, account_id, scope, model_id, window_type, used, limit_value,
        remaining, reset_at, observed_at, ttl_seconds, confidence, source
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      observationId,
      input.accountId,
      input.scope,
      input.modelId,
      input.windowType,
      input.used,
      input.limit,
      input.remaining,
      input.resetAt,
      observedAt,
      input.ttlSeconds,
      input.confidence,
      input.source
    );

    const row = this.db.prepare('SELECT * FROM runtime_quota_observations WHERE observation_id = ?').get(observationId) as QuotaRow;
    return rowToQuotaObservation(row, now.getTime());
  }

  getLatestQuotaObservations(accountId: RuntimeAccountId, now = new Date()): QuotaObservation[] {
    const parsedId = RuntimeAccountIdSchema.safeParse(accountId);
    if (!parsedId.success) return [];
    const rows = this.db.prepare(`
      SELECT * FROM runtime_quota_observations
      WHERE account_id = ?
      ORDER BY observed_at DESC, rowid DESC
      LIMIT 32
    `).all(parsedId.data) as QuotaRow[];

    // Keep the most recent observation per (scope, modelId, windowType).
    const seen = new Set<string>();
    const latest: QuotaObservation[] = [];
    const nowMs = now.getTime();
    for (const row of rows) {
      const key = `${row.scope}|${row.model_id ?? ''}|${row.window_type}`;
      if (seen.has(key)) continue;
      seen.add(key);
      latest.push(rowToQuotaObservation(row, nowMs));
    }
    return latest;
  }
}
