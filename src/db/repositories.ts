import type { Database } from "bun:sqlite";
import type {
  GrantRow,
  KeyRow,
  Nip46ConnectionRow,
  NIP46Mode,
  PolicyRow,
  ServerConfigRow,
  UserRow,
} from "./types";

function now(): number {
  return Math.floor(Date.now() / 1000);
}

function stringifyJson(value: unknown): string {
  return JSON.stringify(value);
}

export class UserRepository {
  constructor(private readonly db: Database) {}

  get(pubkey: string): UserRow | null {
    return this.db
      .query("SELECT * FROM users WHERE pubkey = ?")
      .get(pubkey) as UserRow | null;
  }

  upsert(input: {
    pubkey: string;
    enabled?: boolean;
    label?: string | null;
  }): UserRow {
    const ts = now();
    this.db
      .query(
        `
        INSERT INTO users (pubkey, enabled, label, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(pubkey) DO UPDATE SET
          enabled = COALESCE(excluded.enabled, users.enabled),
          label = COALESCE(excluded.label, users.label),
          updated_at = excluded.updated_at
      `,
      )
      .run(
        input.pubkey,
        input.enabled === undefined ? 1 : Number(input.enabled),
        input.label ?? null,
        ts,
        ts,
      );

    return this.get(input.pubkey)!;
  }

  list(): UserRow[] {
    return this.db
      .query("SELECT * FROM users ORDER BY created_at ASC")
      .all() as UserRow[];
  }

  delete(pubkey: string): UserRow | null {
    const row = this.get(pubkey);
    if (!row) return null;
    this.db.query("DELETE FROM users WHERE pubkey = ?").run(pubkey);
    return row;
  }
}

export class KeyRepository {
  constructor(private readonly db: Database) {}

  get(pubkey: string): KeyRow | null {
    return this.db
      .query("SELECT * FROM keys WHERE pubkey = ?")
      .get(pubkey) as KeyRow | null;
  }

  upsert(input: {
    pubkey: string;
    secretRef: string;
    enabled?: boolean;
    label?: string | null;
  }): KeyRow {
    const ts = now();
    this.db
      .query(
        `
        INSERT INTO keys (pubkey, enabled, label, secret_ref, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(pubkey) DO UPDATE SET
          enabled = COALESCE(excluded.enabled, keys.enabled),
          label = COALESCE(excluded.label, keys.label),
          secret_ref = excluded.secret_ref,
          updated_at = excluded.updated_at
      `,
      )
      .run(
        input.pubkey,
        input.enabled === undefined ? 1 : Number(input.enabled),
        input.label ?? null,
        input.secretRef,
        ts,
        ts,
      );

    return this.get(input.pubkey)!;
  }

  list(): KeyRow[] {
    return this.db
      .query("SELECT * FROM keys ORDER BY created_at ASC")
      .all() as KeyRow[];
  }

  update(
    pubkey: string,
    patch: { enabled?: boolean; label?: string | null },
  ): KeyRow | null {
    const existing = this.get(pubkey);
    if (!existing) return null;

    this.db
      .query(
        "UPDATE keys SET enabled = ?, label = ?, updated_at = ? WHERE pubkey = ?",
      )
      .run(
        patch.enabled === undefined ? existing.enabled : Number(patch.enabled),
        patch.label ?? existing.label,
        now(),
        pubkey,
      );

    return this.get(pubkey);
  }

  delete(pubkey: string): KeyRow | null {
    const row = this.get(pubkey);
    if (!row) return null;
    this.db.query("DELETE FROM keys WHERE pubkey = ?").run(pubkey);
    return row;
  }
}

export class GrantRepository {
  constructor(private readonly db: Database) {}

  get(userPubkey: string, keyPubkey: string): GrantRow | null {
    return this.db
      .query("SELECT * FROM grants WHERE user_pubkey = ? AND key_pubkey = ?")
      .get(userPubkey, keyPubkey) as GrantRow | null;
  }

  upsert(input: {
    userPubkey: string;
    keyPubkey: string;
    enabled?: boolean;
    allowUnrestricted?: boolean;
  }): GrantRow {
    const ts = now();
    this.db
      .query(
        `
        INSERT INTO grants (user_pubkey, key_pubkey, enabled, allow_unrestricted, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(user_pubkey, key_pubkey) DO UPDATE SET
          enabled = COALESCE(excluded.enabled, grants.enabled),
          allow_unrestricted = COALESCE(excluded.allow_unrestricted, grants.allow_unrestricted),
          updated_at = excluded.updated_at
      `,
      )
      .run(
        input.userPubkey,
        input.keyPubkey,
        input.enabled === undefined ? 1 : Number(input.enabled),
        input.allowUnrestricted === undefined
          ? 0
          : Number(input.allowUnrestricted),
        ts,
        ts,
      );

    return this.db
      .query("SELECT * FROM grants WHERE user_pubkey = ? AND key_pubkey = ?")
      .get(input.userPubkey, input.keyPubkey) as GrantRow;
  }

  delete(userPubkey: string, keyPubkey: string): GrantRow | null {
    const row = this.get(userPubkey, keyPubkey);
    if (!row) return null;
    this.db
      .query("DELETE FROM grants WHERE user_pubkey = ? AND key_pubkey = ?")
      .run(userPubkey, keyPubkey);
    return row;
  }

  list(): GrantRow[] {
    return this.db
      .query("SELECT * FROM grants ORDER BY created_at ASC")
      .all() as GrantRow[];
  }

  listEnabledKeyPubkeysByUser(userPubkey: string): string[] {
    return this.db
      .query(
        `
        SELECT g.key_pubkey
        FROM grants g
        INNER JOIN keys k ON k.pubkey = g.key_pubkey
        WHERE g.user_pubkey = ?
          AND g.enabled = 1
          AND k.enabled = 1
        ORDER BY g.created_at ASC
      `,
      )
      .all(userPubkey)
      .map((row) => (row as { key_pubkey: string }).key_pubkey);
  }
}

export class PolicyRepository {
  constructor(private readonly db: Database) {}

  get(
    userPubkey: string,
    keyPubkey: string,
    policyKey: string,
  ): PolicyRow | null {
    return this.db
      .query(
        "SELECT * FROM policies WHERE user_pubkey = ? AND key_pubkey = ? AND policy_key = ?",
      )
      .get(userPubkey, keyPubkey, policyKey) as PolicyRow | null;
  }

  upsert(input: {
    userPubkey: string;
    keyPubkey: string;
    policyKey: string;
    enabled?: boolean;
    value?: string;
  }): PolicyRow {
    const ts = now();
    const existing = this.get(
      input.userPubkey,
      input.keyPubkey,
      input.policyKey,
    );
    const enabled =
      input.enabled ?? (existing ? Boolean(existing.enabled) : true);
    const value = input.value ?? existing?.value ?? "";

    this.db
      .query(
        `
        INSERT INTO policies (user_pubkey, key_pubkey, policy_key, enabled, value, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(user_pubkey, key_pubkey, policy_key) DO UPDATE SET
          enabled = excluded.enabled,
          value = excluded.value,
          updated_at = excluded.updated_at
      `,
      )
      .run(
        input.userPubkey,
        input.keyPubkey,
        input.policyKey,
        Number(enabled),
        value,
        ts,
        ts,
      );

    return this.get(input.userPubkey, input.keyPubkey, input.policyKey)!;
  }

  delete(
    userPubkey: string,
    keyPubkey: string,
    policyKey: string,
  ): PolicyRow | null {
    const row = this.get(userPubkey, keyPubkey, policyKey);
    if (!row) return null;
    this.db
      .query(
        "DELETE FROM policies WHERE user_pubkey = ? AND key_pubkey = ? AND policy_key = ?",
      )
      .run(userPubkey, keyPubkey, policyKey);
    return row;
  }

  listByGrant(userPubkey: string, keyPubkey: string): PolicyRow[] {
    return this.db
      .query(
        "SELECT * FROM policies WHERE user_pubkey = ? AND key_pubkey = ? ORDER BY policy_key ASC",
      )
      .all(userPubkey, keyPubkey) as PolicyRow[];
  }
}

export class Nip46ConnectionRepository {
  constructor(private readonly db: Database) {}

  create(input: {
    id: string;
    userPubkey: string;
    keyPubkey: string;
    mode: NIP46Mode;
    relays: string[];
    nostrconnectUri?: string | null;
    secretHash?: string | null;
    effectivePerms?: string[] | null;
  }): Nip46ConnectionRow {
    const ts = now();
    this.db
      .query(
        `
        INSERT INTO nip46_connections (
          id, user_pubkey, key_pubkey, mode, relays_json, nostrconnect_uri, secret_hash, secret_consumed_at,
          effective_perms_json, restore_failure_count, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, 0, ?, ?)
      `,
      )
      .run(
        input.id,
        input.userPubkey,
        input.keyPubkey,
        input.mode,
        stringifyJson(input.relays),
        input.nostrconnectUri ?? null,
        input.secretHash ?? null,
        input.effectivePerms ? stringifyJson(input.effectivePerms) : null,
        ts,
        ts,
      );

    return this.get(input.id)!;
  }

  get(id: string): Nip46ConnectionRow | null {
    return this.db
      .query("SELECT * FROM nip46_connections WHERE id = ?")
      .get(id) as Nip46ConnectionRow | null;
  }

  list(): Nip46ConnectionRow[] {
    return this.db
      .query("SELECT * FROM nip46_connections ORDER BY created_at ASC")
      .all() as Nip46ConnectionRow[];
  }

  listByUser(userPubkey: string): Nip46ConnectionRow[] {
    return this.db
      .query(
        "SELECT * FROM nip46_connections WHERE user_pubkey = ? ORDER BY created_at ASC",
      )
      .all(userPubkey) as Nip46ConnectionRow[];
  }

  listByKeyPubkey(keyPubkey: string): Nip46ConnectionRow[] {
    return this.db
      .query(
        "SELECT * FROM nip46_connections WHERE key_pubkey = ? ORDER BY created_at ASC",
      )
      .all(keyPubkey) as Nip46ConnectionRow[];
  }

  markSecretConsumed(id: string): void {
    this.db
      .query(
        "UPDATE nip46_connections SET secret_consumed_at = ?, updated_at = ? WHERE id = ?",
      )
      .run(now(), now(), id);
  }

  incrementRestoreFailureCount(id: string): void {
    this.db
      .query(
        `
        UPDATE nip46_connections
        SET restore_failure_count = restore_failure_count + 1,
            updated_at = ?
        WHERE id = ?
      `,
      )
      .run(now(), id);
  }

  resetRestoreFailureCount(id: string): void {
    this.db
      .query(
        "UPDATE nip46_connections SET restore_failure_count = 0, updated_at = ? WHERE id = ?",
      )
      .run(now(), id);
  }

  delete(id: string): Nip46ConnectionRow | null {
    const row = this.get(id);
    if (!row) return null;
    this.db.query("DELETE FROM nip46_connections WHERE id = ?").run(id);
    return row;
  }
}

export class ServerConfigRepository {
  constructor(private readonly db: Database) {}

  get(): ServerConfigRow | null {
    return this.db
      .query("SELECT * FROM server_config WHERE id = 1")
      .get() as ServerConfigRow | null;
  }

  set(input: {
    adminPubkey: string;
    commsSecretRef: string;
    relayUrls: string[];
  }): ServerConfigRow {
    const ts = now();
    this.db
      .query(
        `
        INSERT INTO server_config (id, admin_pubkey, comms_secret_ref, relay_urls_json, updated_at)
        VALUES (1, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          admin_pubkey = excluded.admin_pubkey,
          comms_secret_ref = excluded.comms_secret_ref,
          relay_urls_json = excluded.relay_urls_json,
          updated_at = excluded.updated_at
      `,
      )
      .run(
        input.adminPubkey,
        input.commsSecretRef,
        stringifyJson(input.relayUrls),
        ts,
      );

    return this.get()!;
  }
}

export type Repositories = {
  users: UserRepository;
  keys: KeyRepository;
  grants: GrantRepository;
  policies: PolicyRepository;
  nip46Connections: Nip46ConnectionRepository;
  serverConfig: ServerConfigRepository;
};

export function createRepositories(db: Database): Repositories {
  return {
    users: new UserRepository(db),
    keys: new KeyRepository(db),
    grants: new GrantRepository(db),
    policies: new PolicyRepository(db),
    nip46Connections: new Nip46ConnectionRepository(db),
    serverConfig: new ServerConfigRepository(db),
  };
}
