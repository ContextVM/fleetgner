export const MIGRATIONS: string[] = [
  `
  PRAGMA journal_mode = WAL;

  CREATE TABLE IF NOT EXISTS users (
    pubkey TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 1,
    label TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS keys (
    pubkey TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 1,
    label TEXT,
    secret_ref TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS grants (
    user_pubkey TEXT NOT NULL,
    key_pubkey TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    allow_unrestricted INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_pubkey, key_pubkey),
    FOREIGN KEY (user_pubkey) REFERENCES users(pubkey) ON DELETE CASCADE,
    FOREIGN KEY (key_pubkey) REFERENCES keys(pubkey) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS policies (
    user_pubkey TEXT NOT NULL,
    key_pubkey TEXT NOT NULL,
    policy_key TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    value TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_pubkey, key_pubkey, policy_key),
    FOREIGN KEY (user_pubkey, key_pubkey) REFERENCES grants(user_pubkey, key_pubkey) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS nip46_connections (
    id TEXT PRIMARY KEY,
    user_pubkey TEXT NOT NULL,
    key_pubkey TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('bunker', 'nostrconnect')),
    relays_json TEXT NOT NULL,
    nostrconnect_uri TEXT,
    secret_hash TEXT,
    secret_consumed_at INTEGER,
    effective_perms_json TEXT,
    restore_failure_count INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (user_pubkey) REFERENCES users(pubkey) ON DELETE CASCADE,
    FOREIGN KEY (key_pubkey) REFERENCES keys(pubkey) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS server_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    admin_pubkey TEXT NOT NULL,
    comms_secret_ref TEXT NOT NULL,
    relay_urls_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_grants_user_pubkey ON grants(user_pubkey);
  CREATE INDEX IF NOT EXISTS idx_grants_key_pubkey ON grants(key_pubkey);
  CREATE INDEX IF NOT EXISTS idx_policies_user_key ON policies(user_pubkey, key_pubkey);
  CREATE INDEX IF NOT EXISTS idx_nip46_user_pubkey ON nip46_connections(user_pubkey);
  CREATE INDEX IF NOT EXISTS idx_nip46_key_pubkey ON nip46_connections(key_pubkey);
  `,
];
