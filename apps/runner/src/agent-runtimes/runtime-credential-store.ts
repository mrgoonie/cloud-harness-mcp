import { randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import {
  HarnessError,
  RuntimeCredentialCreateInputSchema,
  RuntimeCredentialIdSchema,
  RuntimeCredentialMetadataSchema,
  RuntimeCredentialRevokeInputSchema,
  RuntimeCredentialRotateInputSchema,
  RuntimeIdSchema,
  type RuntimeAuthCapability,
  type RuntimeAuthMethodKind,
  type RuntimeAuthState,
  type RuntimeBillingClass,
  type RuntimeCredentialId,
  type RuntimeCredentialMetadata,
  type RuntimeId
} from '@cloud-harness/contracts';
import type { EncryptedSecret, SecretKeyring } from '../secret-keyring.js';

/**
 * Domain-separated AAD context for runtime credentials. Ciphertext encrypted here cannot be
 * decrypted as a Global Secret, Integration Credential, or Model Provider Credential.
 */
export const RUNTIME_CREDENTIAL_CONTEXT = 'runtime_credential';

export function initializeRuntimeCredentialSchema(database: DatabaseSync): void {
  database.exec(`
    CREATE TABLE IF NOT EXISTS runtime_credentials (
      id TEXT PRIMARY KEY,
      principal_id TEXT NOT NULL,
      runtime_id TEXT NOT NULL,
      auth_method TEXT NOT NULL,
      billing_class TEXT NOT NULL,
      label TEXT NOT NULL,
      status TEXT NOT NULL,
      active_version INTEGER NOT NULL,
      generation INTEGER NOT NULL,
      allowed_workspace_ids_json TEXT,
      expires_at INTEGER,
      last_verified_at INTEGER,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_runtime_credentials_principal
      ON runtime_credentials (principal_id, runtime_id, status);
    CREATE TABLE IF NOT EXISTS runtime_credential_versions (
      principal_id TEXT NOT NULL,
      credential_id TEXT NOT NULL,
      version INTEGER NOT NULL,
      key_version INTEGER NOT NULL,
      nonce TEXT NOT NULL,
      ciphertext TEXT NOT NULL,
      auth_tag TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      PRIMARY KEY (credential_id, version),
      FOREIGN KEY (credential_id) REFERENCES runtime_credentials(id) ON DELETE CASCADE
    );
  `);
}

type CredentialRow = {
  id: string;
  principal_id: string;
  runtime_id: string;
  auth_method: RuntimeAuthMethodKind;
  billing_class: RuntimeBillingClass;
  label: string;
  status: RuntimeAuthState;
  active_version: number;
  generation: number;
  allowed_workspace_ids_json: string | null;
  expires_at: number | null;
  last_verified_at: number | null;
  created_at: number;
  updated_at: number;
};

type VersionEnvelopeRow = {
  principal_id: string;
  credential_id: string;
  version: number;
  key_version: number;
  nonce: string;
  ciphertext: string;
  auth_tag: string;
};

function parseWorkspaceAllowlist(json: string | null): string[] | null {
  if (json === null) return null;
  const parsed: unknown = JSON.parse(json);
  return Array.isArray(parsed) ? parsed.filter((entry): entry is string => typeof entry === 'string') : null;
}

function toMetadata(row: CredentialRow): RuntimeCredentialMetadata {
  return RuntimeCredentialMetadataSchema.parse({
    credentialId: row.id,
    runtimeId: row.runtime_id,
    authMethod: row.auth_method,
    billingClass: row.billing_class,
    label: row.label,
    status: row.status,
    activeVersion: row.active_version,
    generation: row.generation,
    allowedWorkspaceIds: parseWorkspaceAllowlist(row.allowed_workspace_ids_json),
    expiresAt: row.expires_at === null ? null : new Date(row.expires_at).toISOString(),
    lastVerifiedAt: row.last_verified_at === null ? null : new Date(row.last_verified_at).toISOString(),
    createdAt: new Date(row.created_at).toISOString(),
    updatedAt: new Date(row.updated_at).toISOString()
  });
}

export type ResolvedRuntimeCredential = {
  metadata: RuntimeCredentialMetadata;
  secretValue: string;
};

export type RuntimeAuthCapabilityLookup = (
  runtimeId: RuntimeId,
  authMethod: RuntimeAuthMethodKind
) => RuntimeAuthCapability | undefined;

/**
 * Principal-scoped, write-only encrypted credential store for managed coding CLI runtimes
 * (#397, #748, ADR 0011).
 *
 * - Encrypts secret material via `SecretKeyring` (AES-256-GCM) with domain-separated AAD
 *   `environmentId: 'runtime_credential'`.
 * - Never exposes raw credentials on `list()` / `get()`; `resolveForRun()` is runner-internal
 *   and enforces principal ownership, active status, expiry, workspace allowlist, and auth policy.
 * - Supports optimistic generation fencing (`expectedGeneration`), immediate revocation, and
 *   key rotation (`rekeyAll`).
 */
export class RuntimeCredentialStore {
  private readonly hostedProduction: boolean;
  private readonly now: () => number;

  constructor(
    private readonly database: DatabaseSync,
    private readonly keyring: SecretKeyring,
    private readonly lookupAuthCapability: RuntimeAuthCapabilityLookup,
    options?: { hostedProduction?: boolean; now?: () => number }
  ) {
    initializeRuntimeCredentialSchema(database);
    this.hostedProduction = options?.hostedProduction ?? false;
    this.now = options?.now ?? Date.now;
  }

  private assertAuthAllowed(runtimeId: RuntimeId, authMethod: RuntimeAuthMethodKind): RuntimeAuthCapability {
    const capability = this.lookupAuthCapability(runtimeId, authMethod);
    if (!capability) {
      throw new HarnessError(
        'NOT_SUPPORTED',
        `auth method "${authMethod}" is not declared by runtime "${runtimeId}"`,
        400,
        false
      );
    }
    if (capability.support === 'unsupported') {
      throw new HarnessError(
        'NOT_SUPPORTED',
        capability.reason ?? `auth method "${authMethod}" is unsupported for runtime "${runtimeId}"`,
        400,
        false
      );
    }
    if (!capability.headlessEligible) {
      throw new HarnessError(
        'NOT_SUPPORTED',
        capability.reason ?? `auth method "${authMethod}" is not eligible for headless runner execution`,
        400,
        false
      );
    }
    if (this.hostedProduction && !capability.hostedProductionAllowed) {
      throw new HarnessError(
        'NOT_SUPPORTED',
        capability.reason ?? `auth method "${authMethod}" is not permitted in hosted production deployments`,
        400,
        false
      );
    }
    return capability;
  }

  private encryptValue(principalId: string, credentialId: string, version: number, value: string): EncryptedSecret {
    return this.keyring.encrypt(value, {
      principalId,
      environmentId: RUNTIME_CREDENTIAL_CONTEXT,
      name: credentialId,
      version
    });
  }

  private insertVersion(principalId: string, credentialId: string, version: number, encrypted: EncryptedSecret, now: number): void {
    this.database.prepare(`
      INSERT INTO runtime_credential_versions (
        principal_id, credential_id, version, key_version, nonce, ciphertext, auth_tag, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      principalId,
      credentialId,
      version,
      encrypted.keyVersion,
      encrypted.nonce.toString('hex'),
      encrypted.ciphertext.toString('hex'),
      encrypted.authTag.toString('hex'),
      now
    );
  }

  private requireRow(principalId: string, credentialId: string): CredentialRow {
    const id = RuntimeCredentialIdSchema.parse(credentialId);
    const row = this.database.prepare(`
      SELECT id, principal_id, runtime_id, auth_method, billing_class, label, status,
             active_version, generation, allowed_workspace_ids_json, expires_at,
             last_verified_at, created_at, updated_at
      FROM runtime_credentials
      WHERE principal_id = ? AND id = ?
    `).get(principalId, id) as CredentialRow | undefined;
    if (!row) {
      throw new HarnessError('NOT_FOUND', 'runtime credential was not found', 404, false);
    }
    return row;
  }

  create(principalId: string, rawInput: unknown): RuntimeCredentialMetadata {
    const input = RuntimeCredentialCreateInputSchema.parse(rawInput);
    const capability = this.assertAuthAllowed(input.runtimeId, input.authMethod);
    const credentialId = RuntimeCredentialIdSchema.parse(`rcred_${randomUUID().replaceAll('-', '')}`);
    const now = this.now();
    const expiresAt = input.expiresAt ? Date.parse(input.expiresAt) : null;
    if (expiresAt !== null && expiresAt <= now) {
      throw new HarnessError('INVALID_INPUT', 'expiresAt must be in the future', 400, false);
    }
    const allowlistJson = input.allowedWorkspaceIds === undefined || input.allowedWorkspaceIds === null
      ? null
      : JSON.stringify(input.allowedWorkspaceIds);
    const encrypted = this.encryptValue(principalId, credentialId, 1, input.secretValue);

    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.database.prepare(`
        INSERT INTO runtime_credentials (
          id, principal_id, runtime_id, auth_method, billing_class, label, status,
          active_version, generation, allowed_workspace_ids_json, expires_at,
          last_verified_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'connected', 1, 1, ?, ?, NULL, ?, ?)
      `).run(
        credentialId,
        principalId,
        input.runtimeId,
        input.authMethod,
        capability.billingClass,
        input.label,
        allowlistJson,
        expiresAt,
        now,
        now
      );
      this.insertVersion(principalId, credentialId, 1, encrypted, now);
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return toMetadata(this.requireRow(principalId, credentialId));
  }

  list(principalId: string, runtimeId?: string): RuntimeCredentialMetadata[] {
    const filteredRuntime = runtimeId !== undefined ? RuntimeIdSchema.parse(runtimeId) : undefined;
    const rows = (filteredRuntime
      ? this.database.prepare(`
          SELECT id, principal_id, runtime_id, auth_method, billing_class, label, status,
                 active_version, generation, allowed_workspace_ids_json, expires_at,
                 last_verified_at, created_at, updated_at
          FROM runtime_credentials
          WHERE principal_id = ? AND runtime_id = ?
          ORDER BY created_at ASC, id ASC
        `).all(principalId, filteredRuntime)
      : this.database.prepare(`
          SELECT id, principal_id, runtime_id, auth_method, billing_class, label, status,
                 active_version, generation, allowed_workspace_ids_json, expires_at,
                 last_verified_at, created_at, updated_at
          FROM runtime_credentials
          WHERE principal_id = ?
          ORDER BY created_at ASC, id ASC
        `).all(principalId)) as CredentialRow[];
    return rows.map(toMetadata);
  }

  get(principalId: string, credentialId: string): RuntimeCredentialMetadata {
    return toMetadata(this.requireRow(principalId, credentialId));
  }

  rotate(principalId: string, rawInput: unknown): RuntimeCredentialMetadata {
    const input = RuntimeCredentialRotateInputSchema.parse(rawInput);
    const current = this.requireRow(principalId, input.credentialId);
    if (current.generation !== input.expectedGeneration) {
      throw new HarnessError('CONFLICT', 'runtime credential generation mismatch', 409, false);
    }
    if (current.status === 'revoked') {
      throw new HarnessError('CONFLICT', 'revoked runtime credential cannot be rotated; create a new connection', 409, false);
    }
    this.assertAuthAllowed(current.runtime_id, current.auth_method);

    const now = this.now();
    const expiresAt = input.expiresAt === undefined
      ? current.expires_at
      : (input.expiresAt === null ? null : Date.parse(input.expiresAt));
    if (expiresAt !== null && expiresAt <= now) {
      throw new HarnessError('INVALID_INPUT', 'expiresAt must be in the future', 400, false);
    }

    const nextVersion = current.active_version + 1;
    const encrypted = this.encryptValue(principalId, current.id, nextVersion, input.secretValue);

    this.database.exec('BEGIN IMMEDIATE');
    try {
      const updated = this.database.prepare(`
        UPDATE runtime_credentials
        SET active_version = ?, status = 'connected', generation = generation + 1,
            expires_at = ?, updated_at = ?
        WHERE principal_id = ? AND id = ? AND generation = ?
      `).run(nextVersion, expiresAt, now, principalId, current.id, input.expectedGeneration);
      if (updated.changes !== 1) {
        throw new HarnessError('CONFLICT', 'runtime credential changed concurrently', 409, true);
      }
      this.insertVersion(principalId, current.id, nextVersion, encrypted, now);
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return toMetadata(this.requireRow(principalId, current.id));
  }

  revoke(principalId: string, rawInput: unknown): RuntimeCredentialMetadata {
    const input = RuntimeCredentialRevokeInputSchema.parse(rawInput);
    const current = this.requireRow(principalId, input.credentialId);
    if (current.generation !== input.expectedGeneration) {
      throw new HarnessError('CONFLICT', 'runtime credential generation mismatch', 409, false);
    }
    const now = this.now();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const updated = this.database.prepare(`
        UPDATE runtime_credentials
        SET status = 'revoked', generation = generation + 1, updated_at = ?
        WHERE principal_id = ? AND id = ? AND generation = ?
      `).run(now, principalId, current.id, input.expectedGeneration);
      if (updated.changes !== 1) {
        throw new HarnessError('CONFLICT', 'runtime credential changed concurrently', 409, true);
      }
      // Erase encrypted ciphertexts immediately on revocation so revoked material cannot be decrypted later.
      this.database.prepare('DELETE FROM runtime_credential_versions WHERE principal_id = ? AND credential_id = ?')
        .run(principalId, current.id);
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return toMetadata(this.requireRow(principalId, current.id));
  }

  markVerified(principalId: string, credentialId: string): RuntimeCredentialMetadata {
    const current = this.requireRow(principalId, credentialId);
    if (current.status === 'revoked') {
      throw new HarnessError('CONFLICT', 'revoked runtime credential cannot be verified', 409, false);
    }
    const now = this.now();
    this.database.prepare(`
      UPDATE runtime_credentials
      SET last_verified_at = ?, updated_at = ?
      WHERE principal_id = ? AND id = ?
    `).run(now, now, principalId, current.id);
    return toMetadata(this.requireRow(principalId, current.id));
  }

  /**
   * Runner-internal scoped credential release for launching a single managed CLI attempt.
   * Verifies principal ownership, runtime binding, live status, expiry, workspace allowlist,
   * and current auth capability policy before decrypting.
   */
  resolveForRun(input: {
    principalId: string;
    credentialId: RuntimeCredentialId;
    runtimeId: RuntimeId;
    workspaceId: string;
  }): ResolvedRuntimeCredential {
    const row = this.requireRow(input.principalId, input.credentialId);
    if (row.runtime_id !== input.runtimeId) {
      throw new HarnessError('FORBIDDEN', 'credential is bound to a different runtime', 403, false);
    }
    this.assertAuthAllowed(row.runtime_id, row.auth_method);

    if (row.status === 'revoked') {
      throw new HarnessError('AUTHENTICATION_FAILED', 'runtime credential has been revoked', 401, false);
    }
    if (row.status !== 'connected') {
      throw new HarnessError('AUTHENTICATION_FAILED', `runtime credential is not active (status: ${row.status})`, 401, false);
    }

    const now = this.now();
    if (row.expires_at !== null && row.expires_at <= now) {
      this.database.prepare(`
        UPDATE runtime_credentials SET status = 'expired', updated_at = ?
        WHERE principal_id = ? AND id = ? AND status = 'connected'
      `).run(now, input.principalId, row.id);
      throw new HarnessError('AUTHENTICATION_FAILED', 'runtime credential has expired; reauthorize or rotate it', 401, false);
    }

    const allowlist = parseWorkspaceAllowlist(row.allowed_workspace_ids_json);
    if (allowlist !== null && !allowlist.includes(input.workspaceId)) {
      throw new HarnessError('FORBIDDEN', 'runtime credential is not authorized for this workspace', 403, false);
    }

    const envelope = this.database.prepare(`
      SELECT principal_id, credential_id, version, key_version, nonce, ciphertext, auth_tag
      FROM runtime_credential_versions
      WHERE principal_id = ? AND credential_id = ? AND version = ?
    `).get(input.principalId, row.id, row.active_version) as VersionEnvelopeRow | undefined;
    if (!envelope) {
      throw new HarnessError('INTERNAL_ERROR', 'active runtime credential ciphertext is missing', 500, false);
    }

    const secretValue = this.keyring.decrypt(
      {
        keyVersion: envelope.key_version,
        nonce: Buffer.from(envelope.nonce, 'hex'),
        ciphertext: Buffer.from(envelope.ciphertext, 'hex'),
        authTag: Buffer.from(envelope.auth_tag, 'hex')
      },
      {
        principalId: input.principalId,
        environmentId: RUNTIME_CREDENTIAL_CONTEXT,
        name: row.id,
        version: row.active_version
      }
    );

    return { metadata: toMetadata(row), secretValue };
  }

  /** Re-encrypts all stored runtime credential envelopes under the keyring's active version (`secrets:rekey`). */
  rekeyAll(): number {
    const rows = this.database.prepare(`
      SELECT principal_id, credential_id, version, key_version, nonce, ciphertext, auth_tag
      FROM runtime_credential_versions
    `).all() as VersionEnvelopeRow[];

    let rekeyed = 0;
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const update = this.database.prepare(`
        UPDATE runtime_credential_versions
        SET key_version = ?, nonce = ?, ciphertext = ?, auth_tag = ?
        WHERE principal_id = ? AND credential_id = ? AND version = ?
      `);
      for (const row of rows) {
        if (row.key_version === this.keyring.activeVersion) continue;
        const next = this.keyring.reencrypt(
          {
            keyVersion: row.key_version,
            nonce: Buffer.from(row.nonce, 'hex'),
            ciphertext: Buffer.from(row.ciphertext, 'hex'),
            authTag: Buffer.from(row.auth_tag, 'hex')
          },
          {
            principalId: row.principal_id,
            environmentId: RUNTIME_CREDENTIAL_CONTEXT,
            name: row.credential_id,
            version: row.version
          }
        );
        update.run(
          next.keyVersion,
          next.nonce.toString('hex'),
          next.ciphertext.toString('hex'),
          next.authTag.toString('hex'),
          row.principal_id,
          row.credential_id,
          row.version
        );
        rekeyed += 1;
      }
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return rekeyed;
  }
}
