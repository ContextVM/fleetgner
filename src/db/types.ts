export type UnixSeconds = number;

export type UserRow = {
  pubkey: string;
  enabled: number;
  label: string | null;
  created_at: UnixSeconds;
  updated_at: UnixSeconds;
};

export type KeyRow = {
  pubkey: string;
  enabled: number;
  label: string | null;
  secret_ref: string;
  created_at: UnixSeconds;
  updated_at: UnixSeconds;
};

export type GrantRow = {
  user_pubkey: string;
  key_pubkey: string;
  enabled: number;
  allow_unrestricted: number;
  created_at: UnixSeconds;
  updated_at: UnixSeconds;
};

export type PolicyRow = {
  user_pubkey: string;
  key_pubkey: string;
  policy_key: string;
  enabled: number;
  value: string;
  created_at: UnixSeconds;
  updated_at: UnixSeconds;
};

export type NIP46Mode = "bunker" | "nostrconnect";

export type Nip46ConnectionRow = {
  id: string;
  user_pubkey: string;
  key_pubkey: string;
  mode: NIP46Mode;
  relays_json: string;
  nostrconnect_uri: string | null;
  secret_hash: string | null;
  secret_consumed_at: UnixSeconds | null;
  effective_perms_json: string | null;
  restore_failure_count: number;
  created_at: UnixSeconds;
  updated_at: UnixSeconds;
};

export type ServerConfigRow = {
  id: 1;
  admin_pubkey: string;
  comms_secret_ref: string;
  relay_urls_json: string;
  updated_at: UnixSeconds;
};
