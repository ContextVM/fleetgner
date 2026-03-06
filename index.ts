import {
  ApplesauceRelayPool,
  NostrServerTransport,
  PrivateKeySigner,
} from "@contextvm/sdk";
import { PrivateKeySigner as ApplesaucePrivateKeySigner } from "applesauce-signers";
import { createFleetgnerMcpServer } from "./src/cvm/server";
import { createDatabase } from "./src/db/client";
import { createRepositories } from "./src/db/repositories";
import { restoreNip46Connections } from "./src/bootstrap";
import { Keyring } from "./src/keys/keyring";
import { Nip46Gateway } from "./src/nip46/gateway";
import { PolicyRegistry } from "./src/policy/registry";
import { SigningCore } from "./src/signing/core";
import { logger } from "./src/utils/logger";

function requiredEnv(name: string): string {
  const value = Bun.env[name];
  if (!value) throw new Error(`missing env: ${name}`);
  return value;
}

async function main(): Promise<void> {
  const adminPubkey = requiredEnv("FLEETGNER_ADMIN_PUBKEY");
  const serverPrivateKey = requiredEnv("FLEETGNER_SERVER_NSEC_OR_HEX");
  const relayUrls = (Bun.env.FLEETGNER_RELAYS ?? "wss://relay.contextvm.org")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const db = createDatabase({
    filename: Bun.env.FLEETGNER_DB_PATH ?? "fleetgner.sqlite",
  });
  logger.info("fleetgner_starting", {
    adminPubkey,
    dbPath: Bun.env.FLEETGNER_DB_PATH ?? "fleetgner.sqlite",
    relayCount: relayUrls.length,
  });
  const repos = createRepositories(db);
  const keyring = new Keyring();
  const policyRegistry = new PolicyRegistry();
  const signingCore = new SigningCore(repos, keyring, policyRegistry);

  const commsSecretRef = "comms:nsec";
  await keyring.getOrCreateCommsSecret(commsSecretRef);
  repos.serverConfig.set({ adminPubkey, commsSecretRef, relayUrls });

  const commsHex = await keyring.getSecretByRef(commsSecretRef);
  const nip46Gateway = new Nip46Gateway(
    repos,
    signingCore,
    ApplesaucePrivateKeySigner.fromKey(commsHex),
  );

  await restoreNip46Connections(repos.nip46Connections, nip46Gateway);

  const server = createFleetgnerMcpServer({
    repos,
    keyring,
    policyRegistry,
    signingCore,
    nip46Gateway,
  });

  const transport = new NostrServerTransport({
    signer: new PrivateKeySigner(serverPrivateKey),
    relayHandler: new ApplesauceRelayPool(relayUrls),
    injectClientPubkey: true,
    serverInfo: {
      name: "fleetgner",
      about: "Delegated Nostr signer over ContextVM",
    },
  });

  await server.connect(transport);
  logger.info("fleetgner_running", {
    relayCount: relayUrls.length,
    restoredConnectionCount: repos.nip46Connections.list().length,
  });

  const shutdown = async () => {
    logger.info("fleetgner_stopping");
    await nip46Gateway.stopAll();
    process.exit(0);
  };

  process.once("SIGINT", () => {
    void shutdown();
  });
  process.once("SIGTERM", () => {
    void shutdown();
  });
}

main().catch((error) => {
  logger.error("fleetgner_start_failed", {
    error: error instanceof Error ? error.message : String(error),
  });
  process.exit(1);
});
