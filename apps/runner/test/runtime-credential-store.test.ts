import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { HarnessError, type RuntimeAuthCapability } from '@cloud-harness/contracts';
import {
  CURATED_MANAGED_CLI_MANIFESTS,
  lookupManagedAuthCapability,
  rekeyRuntimeCredentialsInDatabase,
  RUNTIME_CREDENTIAL_CONTEXT,
  RuntimeCredentialStore,
  type RuntimeCredentialStoreOptions
} from '../src/agent-runtimes/index.js';
import { INTEGRATION_CREDENTIAL_CONTEXT } from '../src/integration-credential-repository.js';
import { SecretKeyring } from '../src/secret-keyring.js';

const dbs: DatabaseSync[] = [];
const keyrings: SecretKeyring[] = [];

afterEach(() => {
  for (const db of dbs.splice(0)) db.close();
  for (const kr of keyrings.splice(0)) kr.close();
});

const WS_ALLOWED = 'ws_0123456789abcdef01234567';
const WS_OTHER = 'ws_fedcba9876543210fedcba98';

function setup(options?: RuntimeCredentialStoreOptions) {
  const db = new DatabaseSync(':memory:');
  const key1 = randomBytes(32);
  const key2 = randomBytes(32);
  const keyring = new SecretKeyring(1, [{ version: 1, key: key1 }]);
  dbs.push(db);
  keyrings.push(keyring);
  const store = new RuntimeCredentialStore(
    db,
    keyring,
    (runtimeId, authMethod) => lookupManagedAuthCapability(CURATED_MANAGED_CLI_MANIFESTS, runtimeId, authMethod),
    options
  );
  return { db, key1, key2, keyring, store };
}

describe('RuntimeCredentialStore (#397, #748)', () => {
  it('stores write-only AES-256-GCM credentials with domain-separated AAD and enforces principal/workspace scope', () => {
    const { db, keyring, store } = setup();
    const created = store.create('principal-a', {
      runtimeId: 'claude-code',
      authMethod: 'api_key',
      label: 'Anthropic Key',
      secretValue: 'sk-ant-test-secret-0001',
      allowedWorkspaceIds: [WS_ALLOWED]
    });

    expect(created.status).toBe('connected');
    expect(created.billingClass).toBe('api_billed');
    expect('secretValue' in (created as Record<string, unknown>)).toBe(false);
    expect(store.list('principal-a')).toHaveLength(1);
    expect(store.list('principal-b')).toEqual([]);

    // Foreign principal gets NOT_FOUND (404), never 403 leak.
    try {
      store.get('principal-b', created.credentialId);
      expect.unreachable('should throw');
    } catch (error) {
      expect((error as HarnessError).code).toBe('NOT_FOUND');
    }

    // Domain-separated AAD prevents decrypting ciphertext under another table's context.
    const rawRow = db.prepare('SELECT key_version, nonce, ciphertext, auth_tag FROM runtime_credential_versions WHERE credential_id = ?')
      .get(created.credentialId) as { key_version: number; nonce: string; ciphertext: string; auth_tag: string };
    expect(rawRow.ciphertext).not.toContain('sk-ant');
    expect(() => keyring.decrypt(
      {
        keyVersion: rawRow.key_version,
        nonce: Buffer.from(rawRow.nonce, 'hex'),
        ciphertext: Buffer.from(rawRow.ciphertext, 'hex'),
        authTag: Buffer.from(rawRow.auth_tag, 'hex')
      },
      { principalId: 'principal-a', environmentId: INTEGRATION_CREDENTIAL_CONTEXT, name: created.credentialId, version: 1 }
    )).toThrow();

    // Scoped release validates workspaceId format, allowlist, and runtime binding.
    const resolved = store.resolveForRun({
      principalId: 'principal-a',
      credentialId: created.credentialId,
      runtimeId: 'claude-code',
      workspaceId: WS_ALLOWED
    });
    expect(resolved.secretValue).toBe('sk-ant-test-secret-0001');
    expect(RUNTIME_CREDENTIAL_CONTEXT).toBe('runtime_credential');

    expect(() => store.resolveForRun({
      principalId: 'principal-a',
      credentialId: created.credentialId,
      runtimeId: 'claude-code',
      workspaceId: 'not-a-valid-workspace-id'
    })).toThrow();
    expect(() => store.resolveForRun({
      principalId: 'principal-a',
      credentialId: created.credentialId,
      runtimeId: 'claude-code',
      workspaceId: WS_OTHER
    })).toThrowError(HarnessError);
    expect(() => store.resolveForRun({
      principalId: 'principal-a',
      credentialId: created.credentialId,
      runtimeId: 'codex-cli',
      workspaceId: WS_ALLOWED
    })).toThrowError(HarnessError);
  });

  it('erases superseded ciphertexts on rotate, projects live expiry, forbids double-revoke, and supports atomic rekey', () => {
    let clock = 1_700_000_000_000;
    const { db, key1, key2, store } = setup({ now: () => clock });

    const created = store.create('principal-a', {
      runtimeId: 'antigravity-cli',
      authMethod: 'api_key',
      label: 'Gemini Key',
      secretValue: 'AIza-secret-v1',
      expiresAt: new Date(clock + 60_000).toISOString()
    });

    // Stale expectedGeneration fails closed with CONFLICT.
    expect(() => store.rotate('principal-a', {
      credentialId: created.credentialId,
      expectedGeneration: 99,
      secretValue: 'AIza-secret-v2'
    })).toThrowError(HarnessError);

    const rotated = store.rotate('principal-a', {
      credentialId: created.credentialId,
      expectedGeneration: 1,
      secretValue: 'AIza-secret-v2',
      expiresAt: new Date(clock + 120_000).toISOString()
    });
    expect(rotated.generation).toBe(2);
    expect(rotated.activeVersion).toBe(2);

    // Superseded version 1 ciphertext was erased during rotation (only active version 2 remains).
    const versionsAfterRotate = db.prepare('SELECT version FROM runtime_credential_versions WHERE credential_id = ?')
      .all(created.credentialId) as Array<{ version: number }>;
    expect(versionsAfterRotate).toEqual([{ version: 2 }]);

    // Atomic rekey via shared helper (also used by secrets:rekey).
    const nextKeyring = new SecretKeyring(2, [{ version: 1, key: key1 }, { version: 2, key: key2 }]);
    keyrings.push(nextKeyring);
    expect(rekeyRuntimeCredentialsInDatabase(db, nextKeyring)).toBe(1);
    expect(rekeyRuntimeCredentialsInDatabase(db, nextKeyring)).toBe(0);

    const rekeyStore = new RuntimeCredentialStore(
      db,
      nextKeyring,
      (runtimeId, authMethod) => lookupManagedAuthCapability(CURATED_MANAGED_CLI_MANIFESTS, runtimeId, authMethod),
      { now: () => clock }
    );
    expect(rekeyStore.resolveForRun({
      principalId: 'principal-a',
      credentialId: created.credentialId,
      runtimeId: 'antigravity-cli',
      workspaceId: WS_ALLOWED
    }).secretValue).toBe('AIza-secret-v2');

    // Live expiry is reflected immediately on get()/list() even before resolveForRun().
    clock += 180_000;
    expect(rekeyStore.get('principal-a', created.credentialId).status).toBe('expired');
    expect(rekeyStore.list('principal-a')[0]?.status).toBe('expired');
    expect(() => rekeyStore.resolveForRun({
      principalId: 'principal-a',
      credentialId: created.credentialId,
      runtimeId: 'antigravity-cli',
      workspaceId: WS_ALLOWED
    })).toThrowError(HarnessError);

    // Revocation immediately erases encrypted versions and rejects a second revoke.
    const revoked = rekeyStore.revoke('principal-a', {
      credentialId: created.credentialId,
      expectedGeneration: 2
    });
    expect(revoked.status).toBe('revoked');
    expect(() => rekeyStore.revoke('principal-a', {
      credentialId: created.credentialId,
      expectedGeneration: 3
    })).toThrowError(HarnessError);

    const remainingRows = db.prepare('SELECT COUNT(*) AS count FROM runtime_credential_versions WHERE credential_id = ?')
      .get(created.credentialId) as { count: number };
    expect(remainingRows.count).toBe(0);
  });

  it('fails closed on unsupported, unknown, experimental, and un-opted-in requires_authorization auth modes', () => {
    const selfHosted = setup({ hostedProduction: false }).store;
    // Interactive consumer login is unsupported headless for all three CLIs.
    for (const runtimeId of ['claude-code', 'codex-cli', 'antigravity-cli'] as const) {
      expect(() => selfHosted.create('principal-a', {
        runtimeId,
        authMethod: 'cli_interactive_login',
        label: 'Interactive',
        secretValue: 'not-allowed'
      })).toThrowError(HarnessError);
    }

    // By default even on self-hosted runners, requires_authorization subscription modes fail closed!
    expect(() => selfHosted.create('principal-a', {
      runtimeId: 'claude-code',
      authMethod: 'setup_token',
      label: 'Subscription Token',
      secretValue: 'sub-token'
    })).toThrowError(HarnessError);
    expect(() => selfHosted.create('principal-a', {
      runtimeId: 'codex-cli',
      authMethod: 'cli_device_login',
      label: 'Device Login',
      secretValue: 'device-token'
    })).toThrowError(HarnessError);

    // Explicit self-hosted owner opt-in enables requires_authorization, while hosted production STILL blocks it.
    const optedInSelfHosted = setup({
      hostedProduction: false,
      authorizedAuthMethods: new Set(['claude-code:setup_token'])
    }).store;
    expect(optedInSelfHosted.create('principal-a', {
      runtimeId: 'claude-code',
      authMethod: 'setup_token',
      label: 'Authorized Self-Hosted Setup Token',
      secretValue: 'sub-token-ok'
    }).status).toBe('connected');

    const optedInHosted = setup({
      hostedProduction: true,
      authorizedAuthMethods: new Set(['claude-code:setup_token'])
    }).store;
    expect(() => optedInHosted.create('principal-a', {
      runtimeId: 'claude-code',
      authMethod: 'setup_token',
      label: 'Hosted Subscription Token',
      secretValue: 'sub-token-blocked'
    })).toThrowError(HarnessError);

    // Unknown and experimental auth modes always fail closed.
    const db = new DatabaseSync(':memory:');
    const keyring = new SecretKeyring(1, [{ version: 1, key: randomBytes(32) }]);
    dbs.push(db);
    keyrings.push(keyring);
    const customCaps: Record<string, RuntimeAuthCapability> = {
      'synthetic-cli:api_key': {
        method: 'api_key',
        billingClass: 'api_billed',
        support: 'unknown',
        headlessEligible: true,
        hostedProductionAllowed: true
      },
      'synthetic-cli:setup_token': {
        method: 'setup_token',
        billingClass: 'subscription',
        support: 'experimental',
        headlessEligible: true,
        hostedProductionAllowed: true
      }
    };
    const customStore = new RuntimeCredentialStore(db, keyring, (r, m) => customCaps[`${r}:${m}`]);
    expect(() => customStore.create('principal-a', {
      runtimeId: 'synthetic-cli',
      authMethod: 'api_key',
      label: 'Unknown',
      secretValue: 'val-1'
    })).toThrowError(HarnessError);
    expect(() => customStore.create('principal-a', {
      runtimeId: 'synthetic-cli',
      authMethod: 'setup_token',
      label: 'Experimental',
      secretValue: 'val-2'
    })).toThrowError(HarnessError);
  });
});
