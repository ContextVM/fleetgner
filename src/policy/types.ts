export type SigningChannel = "cvm" | "nip46";

export type UnsignedNostrEvent = {
  pubkey: string;
  created_at?: number;
  kind: number;
  tags: string[][];
  content: string;
};

export type PolicyContext = {
  channel: SigningChannel;
  callerPubkey: string;
  targetKeyPubkey: string;
  draft: UnsignedNostrEvent;
  now: number;
};

export type PolicyDecision =
  | { allowed: true }
  | { allowed: false; reason: string };
