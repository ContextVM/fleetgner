import { getPublicKey, nip19 } from "nostr-tools";

const SERVICE_NAME = "fleetgner";

export type ImportedKey = {
  pubkey: string;
  nsec: string;
  secretRef: string;
};

function normalizeHexPrivateKey(input: string): string {
  const value = input.trim();

  if (/^[a-fA-F0-9]{64}$/.test(value)) {
    return value.toLowerCase();
  }

  if (value.startsWith("nsec1")) {
    const decoded = nip19.decode(value);
    if (decoded.type !== "nsec") {
      throw new Error("invalid nsec format");
    }

    const data = decoded.data;
    if (!(data instanceof Uint8Array) || data.length !== 32) {
      throw new Error("invalid nsec payload");
    }

    return Buffer.from(data).toString("hex");
  }

  throw new Error("private key must be 64-char hex or nsec");
}

function secretNameForPubkey(pubkey: string): string {
  return `key:${pubkey}:nsec`;
}

function hexToBytes(hex: string): Uint8Array {
  return Uint8Array.from(Buffer.from(hex, "hex"));
}

export class Keyring {
  async importSigningKey(nsecOrHex: string): Promise<ImportedKey> {
    const nsecHex = normalizeHexPrivateKey(nsecOrHex);
    const pubkey = getPublicKey(hexToBytes(nsecHex));
    const secretRef = secretNameForPubkey(pubkey);

    await Bun.secrets.set({
      service: SERVICE_NAME,
      name: secretRef,
      value: nsecHex,
    });

    return {
      pubkey,
      nsec: nsecHex,
      secretRef,
    };
  }

  async getSecretByRef(secretRef: string): Promise<string> {
    const secret = await Bun.secrets.get({
      service: SERVICE_NAME,
      name: secretRef,
    });
    if (!secret) {
      throw new Error(`missing secret for ref: ${secretRef}`);
    }
    return secret;
  }

  async deleteSecretByRef(secretRef: string): Promise<void> {
    await Bun.secrets.delete({ service: SERVICE_NAME, name: secretRef });
  }

  async getOrCreateCommsSecret(secretRef = "comms:nsec"): Promise<string> {
    const existing = await Bun.secrets.get({
      service: SERVICE_NAME,
      name: secretRef,
    });
    if (existing) return existing;

    const randomBytes = crypto.getRandomValues(new Uint8Array(32));
    const hex = Buffer.from(randomBytes).toString("hex");
    await Bun.secrets.set({
      service: SERVICE_NAME,
      name: secretRef,
      value: hex,
    });
    return hex;
  }
}

export { SERVICE_NAME };
