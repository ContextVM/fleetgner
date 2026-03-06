import { nip19 } from "nostr-tools";

export function normalizePubkey(input: string): string {
  const value = input.trim();
  if (/^[a-fA-F0-9]{64}$/.test(value)) return value.toLowerCase();
  if (value.startsWith("npub1")) {
    const decoded = nip19.decode(value);
    if (decoded.type !== "npub") throw new Error("invalid npub");
    return decoded.data;
  }
  throw new Error("pubkey must be hex or npub");
}

export function unixNow(): number {
  return Math.floor(Date.now() / 1000);
}

export async function sha256Hex(value: string): Promise<string> {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Buffer.from(digest).toString("hex");
}
