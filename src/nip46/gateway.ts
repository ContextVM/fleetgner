import {
  Helpers,
  NostrConnectProvider,
  PrivateKeySigner,
} from "applesauce-signers";
import { RelayPool } from "applesauce-relay";
import type { Repositories } from "../db/repositories";
import type { SigningCore } from "../signing/core";
import type { Filter, NostrEvent } from "nostr-tools";
import type { EventTemplate } from "applesauce-core/helpers/event";
import type { NostrPool } from "applesauce-signers";
import { sha256Hex } from "../utils/nostr";
import { logger } from "../utils/logger";

function connectionError(reason: string): Error {
  return new Error(reason);
}

export type StartedProvider = {
  connectionId: string;
  provider: NostrConnectProvider;
};

export class Nip46Gateway {
  private readonly pool = new RelayPool();
  private readonly providers = new Map<string, NostrConnectProvider>();

  constructor(
    private readonly repos: Repositories,
    private readonly signingCore: SigningCore,
    private readonly commsSigner: PrivateKeySigner,
  ) {}

  private getConnectionMethods(): Pick<
    ConstructorParameters<typeof NostrConnectProvider>[0],
    "subscriptionMethod" | "publishMethod" | "pool"
  > {
    const pool: NostrPool = {
      subscription: (relays: string[], filters: Filter[]) =>
        this.pool.subscription(relays, filters),
      publish: (relays: string[], event: NostrEvent) =>
        this.pool.publish(relays, event),
    };

    return {
      subscriptionMethod: (relays: string[], filters: Filter[]) =>
        this.pool.subscription(relays, filters),
      publishMethod: (relays: string[], event: NostrEvent) =>
        this.pool.publish(relays, event),
      pool,
    };
  }

  private ensureConnectionAllowed(connectionId: string): void {
    const connection = this.repos.nip46Connections.get(connectionId);
    if (!connection) throw connectionError("connection_not_found");

    const user = this.repos.users.get(connection.user_pubkey);
    if (!user || !user.enabled) {
      throw connectionError("connection_user_not_enabled");
    }

    const key = this.repos.keys.get(connection.key_pubkey);
    if (!key || !key.enabled) {
      throw connectionError("connection_key_not_enabled");
    }

    const grant = this.repos.grants.get(
      connection.user_pubkey,
      connection.key_pubkey,
    );
    if (!grant || !grant.enabled) {
      throw connectionError("connection_grant_not_enabled");
    }

    const policies = this.repos.policies.listByGrant(
      connection.user_pubkey,
      connection.key_pubkey,
    );
    if (policies.length === 0 && !grant.allow_unrestricted) {
      throw connectionError(
        "connection_grant_not_ready_requires_policy_or_allow_unrestricted",
      );
    }
  }

  async startConnection(connectionId: string): Promise<StartedProvider> {
    const connection = this.repos.nip46Connections.get(connectionId);
    if (!connection) throw connectionError("connection_not_found");
    this.ensureConnectionAllowed(connectionId);

    const existing = this.providers.get(connectionId);
    if (existing) {
      await existing.stop();
      this.providers.delete(connectionId);
    }

    const provider = new NostrConnectProvider({
      ...this.getConnectionMethods(),
      relays: JSON.parse(connection.relays_json),
      signer: this.commsSigner,
      upstream: {
        getPublicKey: async () => connection.key_pubkey,
        signEvent: async (draft: EventTemplate) =>
          this.signingCore.signDraft({
            callerPubkey: connection.user_pubkey,
            channel: "nip46",
            draft: {
              ...(draft as unknown as {
                pubkey?: string;
                created_at?: number;
                kind: number;
                tags: string[][];
                content: string;
              }),
              pubkey: connection.key_pubkey,
            },
          }),
      },
      onConnect: async (client, permissions) => {
        try {
          this.ensureConnectionAllowed(connectionId);
        } catch {
          await this.stopAndDeleteConnection(connectionId);
          return false;
        }
        return Boolean(client && permissions);
      },
      onSignEvent: async (draft, _client) => {
        try {
          this.ensureConnectionAllowed(connectionId);
        } catch (error) {
          await this.stopAndDeleteConnection(connectionId);
          throw error;
        }
        await this.signingCore.signDraft({
          callerPubkey: connection.user_pubkey,
          channel: "nip46",
          draft: {
            ...(draft as unknown as {
              pubkey?: string;
              created_at?: number;
              kind: number;
              tags: string[][];
              content: string;
            }),
            pubkey: connection.key_pubkey,
          },
        });
        return true;
      },
    });

    if (connection.mode === "nostrconnect") {
      const uriString = connection.nostrconnect_uri;
      if (uriString) {
        await provider.start(Helpers.parseNostrConnectURI(uriString));
      } else {
        await provider.start();
      }
    } else {
      await provider.start();
    }

    this.providers.set(connectionId, provider);
    this.repos.nip46Connections.resetRestoreFailureCount(connectionId);
    logger.info("nip46_connection_started", {
      connectionId,
      mode: connection.mode,
      userPubkey: connection.user_pubkey,
      keyPubkey: connection.key_pubkey,
    });
    return { connectionId, provider };
  }

  async stopConnection(connectionId: string): Promise<void> {
    const provider = this.providers.get(connectionId);
    if (!provider) return;
    await provider.stop();
    this.providers.delete(connectionId);
    logger.info("nip46_connection_stopped", { connectionId });
  }

  private async restartConnectionIfAllowed(
    connectionId: string,
  ): Promise<void> {
    try {
      this.ensureConnectionAllowed(connectionId);
    } catch {
      await this.stopConnection(connectionId);
      return;
    }

    await this.startConnection(connectionId);
  }

  async stopAndDeleteConnection(connectionId: string): Promise<void> {
    await this.stopConnection(connectionId);
    this.repos.nip46Connections.delete(connectionId);
    logger.info("nip46_connection_deleted", { connectionId });
  }

  async refreshConnection(connectionId: string): Promise<void> {
    await this.restartConnectionIfAllowed(connectionId);
  }

  async stopConnectionsForUser(userPubkey: string): Promise<void> {
    for (const connection of this.repos.nip46Connections.listByUser(
      userPubkey,
    )) {
      await this.stopConnection(connection.id);
    }
  }

  async refreshConnectionsForUser(userPubkey: string): Promise<void> {
    for (const connection of this.repos.nip46Connections.listByUser(
      userPubkey,
    )) {
      await this.restartConnectionIfAllowed(connection.id);
    }
  }

  async stopConnectionsForKey(keyPubkey: string): Promise<void> {
    for (const connection of this.repos.nip46Connections.listByKeyPubkey(
      keyPubkey,
    )) {
      await this.stopConnection(connection.id);
    }
  }

  async refreshConnectionsForKey(keyPubkey: string): Promise<void> {
    for (const connection of this.repos.nip46Connections.listByKeyPubkey(
      keyPubkey,
    )) {
      await this.restartConnectionIfAllowed(connection.id);
    }
  }

  async stopConnectionsForGrant(
    userPubkey: string,
    keyPubkey: string,
  ): Promise<void> {
    for (const connection of this.repos.nip46Connections.listByUser(
      userPubkey,
    )) {
      if (connection.key_pubkey !== keyPubkey) continue;
      await this.stopConnection(connection.id);
    }
  }

  async stopAndDeleteConnectionsForGrant(
    userPubkey: string,
    keyPubkey: string,
  ): Promise<void> {
    for (const connection of this.repos.nip46Connections.listByUser(
      userPubkey,
    )) {
      if (connection.key_pubkey !== keyPubkey) continue;
      await this.stopAndDeleteConnection(connection.id);
    }
  }

  async refreshConnectionsForGrant(
    userPubkey: string,
    keyPubkey: string,
  ): Promise<void> {
    for (const connection of this.repos.nip46Connections.listByUser(
      userPubkey,
    )) {
      if (connection.key_pubkey !== keyPubkey) continue;
      await this.restartConnectionIfAllowed(connection.id);
    }
  }

  async createBunkerUri(input: {
    connectionId: string;
    userPubkey: string;
    keyPubkey: string;
    relays: string[];
    secret: string;
  }): Promise<string> {
    const secretHash = await sha256Hex(input.secret);
    this.repos.nip46Connections.create({
      id: input.connectionId,
      userPubkey: input.userPubkey,
      keyPubkey: input.keyPubkey,
      mode: "bunker",
      relays: input.relays,
      secretHash,
    });

    const started = await this.startConnection(input.connectionId);
    const uri = await started.provider.getBunkerURI();
    logger.info("nip46_bunker_created", {
      connectionId: input.connectionId,
      userPubkey: input.userPubkey,
      keyPubkey: input.keyPubkey,
      relayCount: input.relays.length,
    });
    return uri;
  }

  async addNostrConnectUri(input: {
    connectionId: string;
    userPubkey: string;
    keyPubkey: string;
    nostrconnectUri: string;
  }): Promise<void> {
    const parsed = Helpers.parseNostrConnectURI(input.nostrconnectUri);
    const secretHash = await sha256Hex(parsed.secret);

    this.repos.nip46Connections.create({
      id: input.connectionId,
      userPubkey: input.userPubkey,
      keyPubkey: input.keyPubkey,
      mode: "nostrconnect",
      relays: parsed.relays,
      nostrconnectUri: input.nostrconnectUri,
      secretHash,
    });

    await this.startConnection(input.connectionId);
    logger.info("nip46_nostrconnect_added", {
      connectionId: input.connectionId,
      userPubkey: input.userPubkey,
      keyPubkey: input.keyPubkey,
    });
  }

  async stopAll(): Promise<void> {
    for (const connectionId of this.providers.keys()) {
      await this.stopConnection(connectionId);
    }
  }
}
