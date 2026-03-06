import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { Repositories } from "../db/repositories";
import { Keyring } from "../keys/keyring";
import type { Nip46Gateway } from "../nip46/gateway";
import { PolicyRegistry } from "../policy/registry";
import type { SigningCore } from "../signing/core";
import { logger } from "../utils/logger";
import { normalizePubkey, unixNow } from "../utils/nostr";

type Services = {
  repos: Repositories;
  keyring: Keyring;
  policyRegistry: PolicyRegistry;
  signingCore: SigningCore;
  nip46Gateway: Nip46Gateway;
};

const PolicyListOutput = z.object({
  policies: z.array(
    z.object({
      name: z.string(),
      description: z.string(),
      input: z.string(),
      example: z.string(),
    }),
  ),
});

const KeyImportInput = z.object({
  nsec: z.string(),
  label: z.string().optional(),
  disable: z.boolean().optional(),
});
const KeyImportOutput = z.object({
  pubkey: z.string(),
  label: z.string(),
  enabled: z.boolean(),
});

const KeyUpdateInput = z.object({
  pubkey: z.string(),
  patch: z.object({
    label: z.string().optional(),
    disable: z.boolean().optional(),
  }),
});
const KeyUpdateOutput = z.object({
  pubkey: z.string(),
  result: z.literal("updated"),
});

const KeyRemoveInput = z.object({
  pubkey: z.string(),
});
const KeyRemoveOutput = z.object({
  pubkey: z.string(),
  removed: z.literal(true),
});

const KeyListOutput = z.object({
  keys: z.array(
    z.object({ pubkey: z.string(), label: z.string(), enabled: z.boolean() }),
  ),
});

const GrantSetInput = z.object({
  user_pubkey: z.string(),
  key_pubkey: z.string(),
  disable: z.boolean().optional(),
  allow_unrestricted: z.boolean().default(false).optional(),
});
const GrantSetOutput = z.object({
  user_pubkey: z.string(),
  key_pubkey: z.string(),
  result: z.enum(["created", "updated"]),
  grant_enabled: z.boolean(),
  is_unrestricted: z.boolean(),
  policy_count: z.number().int().nonnegative(),
});

const GrantRemoveInput = z.object({
  user_pubkey: z.string(),
  key_pubkey: z.string(),
});
const GrantRemoveOutput = z.object({
  user_pubkey: z.string(),
  key_pubkey: z.string(),
  removed: z.literal(true),
});

const PolicySetInput = z.object({
  user_pubkey: z.string(),
  key_pubkey: z.string(),
  policy_key: z.string(),
  disable: z.boolean().optional(),
  policy_value: z.string().optional(),
});
const PolicySetOutput = z.object({
  user_pubkey: z.string(),
  key_pubkey: z.string(),
  policy_key: z.string(),
  result: z.enum(["created", "updated"]),
});

const PolicyRemoveInput = z.object({
  user_pubkey: z.string(),
  key_pubkey: z.string(),
  policy_key: z.string(),
});
const PolicyRemoveOutput = z.object({
  user_pubkey: z.string(),
  key_pubkey: z.string(),
  policy_key: z.string(),
  removed: z.literal(true),
});

const UserSetInput = z.object({
  pubkey: z.string(),
  patch: z.object({
    disable: z.boolean().optional(),
    label: z.string().optional(),
  }),
});
const UserSetOutput = z.object({
  pubkey: z.string(),
  result: z.enum(["created", "updated"]),
});

const UserRemoveInput = z.object({
  pubkey: z.string(),
});
const UserRemoveOutput = z.object({
  pubkey: z.string(),
  removed: z.literal(true),
});

const UserToolConnection = z.object({
  connection_id: z.string(),
  mode: z.enum(["bunker", "nostrconnect"]),
  key_pubkey: z.string(),
  relays: z.array(z.string()),
  nostrconnect_uri: z.string().nullable(),
});

const UserToolGrant = z.object({
  grant_enabled: z.boolean(),
  allow_unrestricted: z.boolean(),
  is_unrestricted: z.boolean(),
  policies: z.record(
    z.string(),
    z.object({ enabled: z.boolean(), value: z.string() }),
  ),
});

const UserSummary = z.object({
  pubkey: z.string(),
  label: z.string(),
  isAdmin: z.boolean(),
  grants: z.record(z.string(), UserToolGrant),
  connections: z.array(UserToolConnection).optional(),
});

const UserListInput = z.object({
  include_connections: z.boolean().default(false).optional(),
});

const UserLookupInput = z.object({
  pubkey: z.string(),
});

const UserListOutput = z.object({
  users: z.array(UserSummary),
});

const UserLookupOutput = z.object({
  user: UserSummary,
});

const ConnectionCreateBunkerUriInput = z.object({
  key_pubkey: z.string().optional(),
  user_pubkey: z.string().optional(),
  secret: z.string().optional(),
  relays: z.array(z.string()).optional(),
});
const ConnectionCreateBunkerUriOutput = z.object({ bunker_uri: z.string() });

const ConnectionAddNostrconnectUriInput = z.object({
  nostrconnect_uri: z.string(),
  key_pubkey: z.string().optional(),
  user_pubkey: z.string().optional(),
});
const ConnectionAddNostrconnectUriOutput = z.object({
  connection_id: z.string(),
  status: z.literal("started"),
});

const SignRawInput = z.object({ event_json: z.string() });
const SignedOutput = z.object({ signed_event_json: z.string() });

function callerPubkey(extra: { _meta?: Record<string, unknown> }): string {
  const raw = extra._meta?.clientPubkey;
  const client = typeof raw === "string" ? raw : undefined;
  if (!client) throw new Error("missing_client_pubkey");
  return normalizePubkey(client);
}

function assertAdmin(repos: Repositories, caller: string): void {
  const cfg = repos.serverConfig.get();
  if (!cfg) throw new Error("server_config_not_initialized");
  if (cfg.admin_pubkey !== caller) throw new Error("admin_only_tool");
}

function callerScope(
  repos: Repositories,
  caller: string,
): { isAdmin: boolean } {
  const isAdmin = (() => {
    try {
      assertAdmin(repos, caller);
      return true;
    } catch {
      return false;
    }
  })();

  if (!isAdmin) {
    const user = repos.users.get(caller);
    if (!user || !user.enabled) {
      throw new Error("user_not_found_or_disabled");
    }
  }

  return { isAdmin };
}

function configuredRelays(repos: Repositories): string[] {
  const cfg = repos.serverConfig.get();
  if (!cfg) throw new Error("server_config_not_initialized");
  const relays = JSON.parse(cfg.relay_urls_json) as string[];
  return relays.filter(Boolean);
}

function enabledFromDisable(disable?: boolean): boolean | undefined {
  return disable === undefined ? undefined : !disable;
}

function nextEnabledValue(
  currentEnabled: number | undefined,
  disable?: boolean,
): boolean {
  return enabledFromDisable(disable) ?? Boolean(currentEnabled ?? 1);
}

function nextAllowUnrestrictedValue(
  currentAllowUnrestricted: number | undefined,
  allowUnrestricted?: boolean,
): boolean {
  return allowUnrestricted ?? Boolean(currentAllowUnrestricted ?? 0);
}

async function runTool<T>(
  toolName: string,
  actorPubkey: string,
  action: () => Promise<T>,
): Promise<T> {
  logger.info("tool_call_started", { toolName, actorPubkey });
  try {
    const result = await action();
    logger.info("tool_call_succeeded", { toolName, actorPubkey });
    return result;
  } catch (error) {
    logger.warn("tool_call_failed", {
      toolName,
      actorPubkey,
      error: error instanceof Error ? error.message : String(error),
    });
    throw error;
  }
}

async function refreshConnectionsForUserState(
  services: Services,
  userPubkey: string,
): Promise<void> {
  await services.nip46Gateway.refreshConnectionsForUser(userPubkey);
}

async function refreshConnectionsForKeyState(
  services: Services,
  keyPubkey: string,
): Promise<void> {
  await services.nip46Gateway.refreshConnectionsForKey(keyPubkey);
}

async function refreshConnectionsForGrantState(
  services: Services,
  userPubkey: string,
  keyPubkey: string,
): Promise<void> {
  await services.nip46Gateway.refreshConnectionsForGrant(userPubkey, keyPubkey);
}

function resolveGrantedKeyPubkey(
  repos: Repositories,
  userPubkey: string,
  keyPubkeyInput?: string,
): string {
  const enabledGrantedKeys =
    repos.grants.listEnabledKeyPubkeysByUser(userPubkey);

  if (keyPubkeyInput) {
    const keyPubkey = normalizePubkey(keyPubkeyInput);
    if (!enabledGrantedKeys.includes(keyPubkey)) {
      throw new Error("grant_not_enabled");
    }
    return keyPubkey;
  }

  if (enabledGrantedKeys.length === 0) {
    throw new Error("no_granted_keys");
  }

  if (enabledGrantedKeys.length > 1) {
    throw new Error(`multiple_granted_keys:${enabledGrantedKeys.join(",")}`);
  }

  return enabledGrantedKeys[0]!;
}

type UserSummaryWithConnections = z.infer<typeof UserSummary>;

function buildUserSummaries(
  services: Services,
  userPubkeys: string[],
  options?: { includeConnections?: boolean },
): UserSummaryWithConnections[] {
  const includeConnections = options?.includeConnections ?? false;
  const adminPubkey = services.repos.serverConfig.get()?.admin_pubkey;
  const users = new Map<string, UserSummaryWithConnections>();

  for (const userPubkey of userPubkeys) {
    const userRow = services.repos.users.get(userPubkey);
    users.set(userPubkey, {
      pubkey: userPubkey,
      label: userRow?.label ?? "",
      isAdmin: adminPubkey === userPubkey,
      grants: {},
      ...(includeConnections ? { connections: [] } : {}),
    });
  }

  for (const grant of services.repos.grants.list()) {
    const user = users.get(grant.user_pubkey);
    if (!user) continue;

    const policyRows = services.repos.policies.listByGrant(
      grant.user_pubkey,
      grant.key_pubkey,
    );
    const policies: Record<string, { enabled: boolean; value: string }> = {};
    for (const row of policyRows) {
      policies[row.policy_key] = {
        enabled: Boolean(row.enabled),
        value: row.value,
      };
    }

    user.grants[grant.key_pubkey] = {
      grant_enabled: Boolean(grant.enabled),
      allow_unrestricted: Boolean(grant.allow_unrestricted),
      is_unrestricted:
        Boolean(grant.allow_unrestricted) && policyRows.length === 0,
      policies,
    };
  }

  if (includeConnections) {
    for (const connection of services.repos.nip46Connections.list()) {
      const user = users.get(connection.user_pubkey);
      if (!user?.connections) continue;

      user.connections.push({
        connection_id: connection.id,
        mode: connection.mode,
        key_pubkey: connection.key_pubkey,
        relays: JSON.parse(connection.relays_json) as string[],
        nostrconnect_uri:
          connection.mode === "nostrconnect"
            ? connection.nostrconnect_uri
            : null,
      });
    }
  }

  return userPubkeys
    .map((userPubkey) => users.get(userPubkey))
    .filter((user): user is UserSummaryWithConnections => Boolean(user));
}

function isGrantUnrestricted(
  repos: Repositories,
  userPubkey: string,
  keyPubkey: string,
): { isUnrestricted: boolean; policyCount: number } {
  const grant = repos.grants.get(userPubkey, keyPubkey);
  const policyCount = repos.policies.listByGrant(userPubkey, keyPubkey).length;
  return {
    isUnrestricted: Boolean(grant?.allow_unrestricted) && policyCount === 0,
    policyCount,
  };
}

export function createFleetgnerMcpServer(services: Services): McpServer {
  const server = new McpServer({ name: "fleetgner", version: "0.1.0" });

  server.registerTool(
    "policy_list",
    {
      title: "List Policies",
      description: "List built-in policies and expected input values",
      outputSchema: PolicyListOutput,
    },
    async (_extra) => {
      const out = PolicyListOutput.parse({
        policies: services.policyRegistry.list().map((p) => ({
          name: p.name,
          description: p.description,
          input: p.input,
          example: p.example,
        })),
      });
      return { content: [], structuredContent: out };
    },
  );

  server.registerTool(
    "key_update",
    {
      title: "Update Key",
      description: "Admin-only: update existing key metadata",
      inputSchema: KeyUpdateInput,
      outputSchema: KeyUpdateOutput,
    },
    async ({ pubkey, patch }, extra) => {
      const caller = callerPubkey(extra);
      return await runTool("key_update", caller, async () => {
        assertAdmin(services.repos, caller);

        const normalizedPubkey = normalizePubkey(pubkey);
        const existing = services.repos.keys.get(normalizedPubkey);
        if (!existing) throw new Error("key_not_found_use_key_import");

        const nextEnabled = enabledFromDisable(patch.disable);

        const updated = services.repos.keys.update(normalizedPubkey, {
          enabled: nextEnabled,
          label: patch.label,
        });
        if (!updated) throw new Error("key_not_found");
        await refreshConnectionsForKeyState(services, normalizedPubkey);

        const out = KeyUpdateOutput.parse({
          pubkey: normalizedPubkey,
          result: "updated",
        });
        return { content: [], structuredContent: out };
      });
    },
  );

  server.registerTool(
    "key_remove",
    {
      title: "Remove Key",
      description:
        "Admin-only: hard delete key metadata and signing secret, cascading grants/policies/connections",
      inputSchema: KeyRemoveInput,
      outputSchema: KeyRemoveOutput,
    },
    async ({ pubkey }, extra) => {
      const caller = callerPubkey(extra);
      return await runTool("key_remove", caller, async () => {
        assertAdmin(services.repos, caller);

        const normalizedPubkey = normalizePubkey(pubkey);
        await services.nip46Gateway.stopConnectionsForKey(normalizedPubkey);

        const deleted = services.repos.keys.delete(normalizedPubkey);
        if (!deleted) throw new Error("key_not_found");
        await services.keyring.deleteSecretByRef(deleted.secret_ref);

        const out = KeyRemoveOutput.parse({
          pubkey: normalizedPubkey,
          removed: true,
        });
        return { content: [], structuredContent: out };
      });
    },
  );

  server.registerTool(
    "key_import",
    {
      title: "Import Signing Key",
      description:
        "Admin-only: import nsec/hex private key into Bun secrets and DB metadata",
      inputSchema: KeyImportInput,
      outputSchema: KeyImportOutput,
    },
    async ({ nsec, label, disable }, extra) => {
      const caller = callerPubkey(extra);
      return await runTool("key_import", caller, async () => {
        assertAdmin(services.repos, caller);

        const imported = await services.keyring.importSigningKey(nsec);
        const row = services.repos.keys.upsert({
          pubkey: imported.pubkey,
          secretRef: imported.secretRef,
          label: label ?? null,
          enabled: enabledFromDisable(disable),
        });

        const out = KeyImportOutput.parse({
          pubkey: row.pubkey,
          label: row.label ?? "",
          enabled: Boolean(row.enabled),
        });
        return { content: [], structuredContent: out };
      });
    },
  );

  server.registerTool(
    "user_set",
    {
      title: "Set User",
      description: "Admin-only: create or update user metadata",
      inputSchema: UserSetInput,
      outputSchema: UserSetOutput,
    },
    async ({ pubkey, patch }, extra) => {
      const caller = callerPubkey(extra);
      return await runTool("user_set", caller, async () => {
        assertAdmin(services.repos, caller);

        const userPubkey = normalizePubkey(pubkey);
        const existing = services.repos.users.get(userPubkey);
        services.repos.users.upsert({
          pubkey: userPubkey,
          enabled: enabledFromDisable(patch.disable),
          label: patch.label,
        });
        await refreshConnectionsForUserState(services, userPubkey);

        const out = UserSetOutput.parse({
          pubkey: userPubkey,
          result: existing ? "updated" : "created",
        });
        return { content: [], structuredContent: out };
      });
    },
  );

  server.registerTool(
    "user_remove",
    {
      title: "Remove User",
      description: "Admin-only: hard delete user and cascaded resources",
      inputSchema: UserRemoveInput,
      outputSchema: UserRemoveOutput,
    },
    async ({ pubkey }, extra) => {
      const caller = callerPubkey(extra);
      return await runTool("user_remove", caller, async () => {
        assertAdmin(services.repos, caller);
        const userPubkey = normalizePubkey(pubkey);
        await services.nip46Gateway.stopConnectionsForUser(userPubkey);
        const removed = services.repos.users.delete(userPubkey);
        if (!removed) throw new Error("user_not_found");
        const out = UserRemoveOutput.parse({
          pubkey: userPubkey,
          removed: true,
        });
        return { content: [], structuredContent: out };
      });
    },
  );

  server.registerTool(
    "grant_set",
    {
      title: "Set Grant",
      description:
        "Admin-only: create or update a grant for (user,key); unrestricted zero-policy grants require explicit opt-in",
      inputSchema: GrantSetInput,
      outputSchema: GrantSetOutput,
    },
    async ({ user_pubkey, key_pubkey, disable, allow_unrestricted }, extra) => {
      const caller = callerPubkey(extra);
      return await runTool("grant_set", caller, async () => {
        assertAdmin(services.repos, caller);
        const userPubkey = normalizePubkey(user_pubkey);
        const keyPubkey = normalizePubkey(key_pubkey);
        const existing = services.repos.grants.get(userPubkey, keyPubkey);

        const key = services.repos.keys.get(keyPubkey);
        if (!key) throw new Error(`key_not_found:${keyPubkey}`);

        const user = services.repos.users.get(userPubkey);
        if (!user) throw new Error(`user_not_found:${userPubkey}`);

        const nextEnabled = nextEnabledValue(existing?.enabled, disable);
        const nextAllowUnrestricted = nextAllowUnrestrictedValue(
          existing?.allow_unrestricted,
          allow_unrestricted,
        );

        const grant = services.repos.grants.upsert({
          userPubkey,
          keyPubkey,
          enabled: nextEnabled,
          allowUnrestricted: nextAllowUnrestricted,
        });
        await refreshConnectionsForGrantState(services, userPubkey, keyPubkey);
        const { isUnrestricted, policyCount } = isGrantUnrestricted(
          services.repos,
          userPubkey,
          keyPubkey,
        );
        const out = GrantSetOutput.parse({
          user_pubkey: userPubkey,
          key_pubkey: keyPubkey,
          result: existing ? "updated" : "created",
          grant_enabled: Boolean(grant.enabled),
          is_unrestricted: isUnrestricted,
          policy_count: policyCount,
        });
        return { content: [], structuredContent: out };
      });
    },
  );

  server.registerTool(
    "grant_remove",
    {
      title: "Remove Grant",
      description: "Admin-only: hard delete grant and cascade policies",
      inputSchema: GrantRemoveInput,
      outputSchema: GrantRemoveOutput,
    },
    async ({ user_pubkey, key_pubkey }, extra) => {
      const caller = callerPubkey(extra);
      return await runTool("grant_remove", caller, async () => {
        assertAdmin(services.repos, caller);
        const userPubkey = normalizePubkey(user_pubkey);
        const keyPubkey = normalizePubkey(key_pubkey);
        await services.nip46Gateway.stopAndDeleteConnectionsForGrant(
          userPubkey,
          keyPubkey,
        );
        const removed = services.repos.grants.delete(userPubkey, keyPubkey);
        if (!removed) throw new Error("grant_not_found");
        const out = GrantRemoveOutput.parse({
          user_pubkey: userPubkey,
          key_pubkey: keyPubkey,
          removed: true,
        });
        return { content: [], structuredContent: out };
      });
    },
  );

  server.registerTool(
    "policy_set",
    {
      title: "Set Policy",
      description: "Admin-only: create or update one policy for (user,key)",
      inputSchema: PolicySetInput,
      outputSchema: PolicySetOutput,
    },
    async (
      { user_pubkey, key_pubkey, policy_key, disable, policy_value },
      extra,
    ) => {
      const caller = callerPubkey(extra);
      assertAdmin(services.repos, caller);
      const userPubkey = normalizePubkey(user_pubkey);
      const keyPubkey = normalizePubkey(key_pubkey);

      const grant = services.repos.grants.get(userPubkey, keyPubkey);
      if (!grant) throw new Error("grant_not_found");

      const policyKey = policy_key.trim();
      if (policy_value !== undefined) {
        services.policyRegistry.parseAndValidate(policyKey, policy_value);
      }

      const existing = services.repos.policies.get(
        userPubkey,
        keyPubkey,
        policyKey,
      );
      if (!existing && policy_value === undefined) {
        throw new Error("policy_value_required_for_new_policy");
      }

      services.repos.policies.upsert({
        userPubkey,
        keyPubkey,
        policyKey,
        enabled: enabledFromDisable(disable),
        value: policy_value,
      });
      await refreshConnectionsForGrantState(services, userPubkey, keyPubkey);

      const out = PolicySetOutput.parse({
        user_pubkey: userPubkey,
        key_pubkey: keyPubkey,
        policy_key: policyKey,
        result: existing ? "updated" : "created",
      });
      return { content: [], structuredContent: out };
    },
  );

  server.registerTool(
    "policy_remove",
    {
      title: "Remove Policy",
      description: "Admin-only: hard delete one policy row",
      inputSchema: PolicyRemoveInput,
      outputSchema: PolicyRemoveOutput,
    },
    async ({ user_pubkey, key_pubkey, policy_key }, extra) => {
      const caller = callerPubkey(extra);
      assertAdmin(services.repos, caller);
      const userPubkey = normalizePubkey(user_pubkey);
      const keyPubkey = normalizePubkey(key_pubkey);
      const policyKey = policy_key.trim();

      const removed = services.repos.policies.delete(
        userPubkey,
        keyPubkey,
        policyKey,
      );
      if (!removed) throw new Error("policy_not_found");
      await refreshConnectionsForGrantState(services, userPubkey, keyPubkey);

      const out = PolicyRemoveOutput.parse({
        user_pubkey: userPubkey,
        key_pubkey: keyPubkey,
        policy_key: policyKey,
        removed: true,
      });
      return { content: [], structuredContent: out };
    },
  );

  server.registerTool(
    "user_list",
    {
      title: "List Users",
      description:
        "List visible users with grants and policies; optionally include connection metadata",
      inputSchema: UserListInput,
      outputSchema: UserListOutput,
    },
    async ({ include_connections }, extra) => {
      const caller = callerPubkey(extra);
      const { isAdmin } = callerScope(services.repos, caller);

      const visibleUsers = isAdmin
        ? [
            ...new Set([
              caller,
              ...services.repos.users.list().map((u) => u.pubkey),
            ]),
          ]
        : [caller];

      const out = UserListOutput.parse({
        users: buildUserSummaries(services, visibleUsers, {
          includeConnections: include_connections,
        }),
      });
      return { content: [], structuredContent: out };
    },
  );

  server.registerTool(
    "user_lookup",
    {
      title: "Lookup User",
      description: "Admin-only: fetch full metadata for one user by pubkey",
      inputSchema: UserLookupInput,
      outputSchema: UserLookupOutput,
    },
    async ({ pubkey }, extra) => {
      const caller = callerPubkey(extra);
      assertAdmin(services.repos, caller);

      const userPubkey = normalizePubkey(pubkey);
      const user = services.repos.users.get(userPubkey);
      if (!user || !user.enabled) throw new Error("user_not_found_or_disabled");

      const [userSummary] = buildUserSummaries(services, [userPubkey], {
        includeConnections: true,
      });
      if (!userSummary) throw new Error("user_not_found_or_disabled");

      const out = UserLookupOutput.parse({ user: userSummary });
      return { content: [], structuredContent: out };
    },
  );

  server.registerTool(
    "connection_create_bunker_uri",
    {
      title: "Create Bunker URI",
      description: "Create and start a bunker connection for a user/key pair",
      inputSchema: ConnectionCreateBunkerUriInput,
      outputSchema: ConnectionCreateBunkerUriOutput,
    },
    async ({ key_pubkey, user_pubkey, secret, relays }, extra) => {
      const caller = callerPubkey(extra);
      const { isAdmin } = callerScope(services.repos, caller);

      if (!isAdmin && user_pubkey) {
        throw new Error("user_pubkey_admin_only");
      }

      const userPubkey = normalizePubkey(user_pubkey ?? caller);
      const keyPubkey = resolveGrantedKeyPubkey(
        services.repos,
        userPubkey,
        key_pubkey,
      );

      const user = services.repos.users.get(userPubkey);
      if (!user || !user.enabled) throw new Error("user_not_found_or_disabled");
      const key = services.repos.keys.get(keyPubkey);
      if (!key || !key.enabled) throw new Error("key_not_found_or_disabled");
      const grant = services.repos.grants.get(userPubkey, keyPubkey);
      if (!grant || !grant.enabled) throw new Error("grant_not_enabled");

      const connectionId = crypto.randomUUID();
      const bunkerSecret = secret ?? crypto.randomUUID().replaceAll("-", "");
      const relayList = (relays ?? configuredRelays(services.repos))
        .map((r) => r.trim())
        .filter(Boolean);

      const bunkerUri = await services.nip46Gateway.createBunkerUri({
        connectionId,
        userPubkey,
        keyPubkey,
        relays: relayList,
        secret: bunkerSecret,
      });

      const out = ConnectionCreateBunkerUriOutput.parse({
        bunker_uri: bunkerUri,
      });
      return { content: [], structuredContent: out };
    },
  );

  server.registerTool(
    "connection_add_nostrconnect_uri",
    {
      title: "Add Nostr Connect URI",
      description: "Register and start a client-initiated nostrconnect URI",
      inputSchema: ConnectionAddNostrconnectUriInput,
      outputSchema: ConnectionAddNostrconnectUriOutput,
    },
    async ({ nostrconnect_uri, key_pubkey, user_pubkey }, extra) => {
      const caller = callerPubkey(extra);
      const { isAdmin } = callerScope(services.repos, caller);

      if (!isAdmin && user_pubkey) {
        throw new Error("user_pubkey_admin_only");
      }

      const userPubkey = normalizePubkey(user_pubkey ?? caller);
      const keyPubkey = resolveGrantedKeyPubkey(
        services.repos,
        userPubkey,
        key_pubkey,
      );

      const user = services.repos.users.get(userPubkey);
      if (!user || !user.enabled) throw new Error("user_not_found_or_disabled");
      const key = services.repos.keys.get(keyPubkey);
      if (!key || !key.enabled) throw new Error("key_not_found_or_disabled");
      const grant = services.repos.grants.get(userPubkey, keyPubkey);
      if (!grant || !grant.enabled) throw new Error("grant_not_enabled");

      const connectionId = crypto.randomUUID();

      await services.nip46Gateway.addNostrConnectUri({
        connectionId,
        userPubkey,
        keyPubkey,
        nostrconnectUri: nostrconnect_uri,
      });

      const out = ConnectionAddNostrconnectUriOutput.parse({
        connection_id: connectionId,
        status: "started",
      });
      return { content: [], structuredContent: out };
    },
  );

  server.registerTool(
    "key_list",
    {
      title: "List Keys",
      description: "Admin-only: list signing key metadata",
      outputSchema: KeyListOutput,
    },
    async (extra) => {
      const caller = callerPubkey(extra);
      assertAdmin(services.repos, caller);
      const out = KeyListOutput.parse({
        keys: services.repos.keys.list().map((k) => ({
          pubkey: k.pubkey,
          label: k.label ?? "",
          enabled: Boolean(k.enabled),
        })),
      });
      return { content: [], structuredContent: out };
    },
  );

  server.registerTool(
    "sign_event_raw",
    {
      title: "Sign Event Raw",
      description:
        "User tool: sign unsigned event JSON via centralized signing core",
      inputSchema: SignRawInput,
      outputSchema: SignedOutput,
    },
    async ({ event_json }, extra) => {
      const caller = callerPubkey(extra);
      const draft = JSON.parse(event_json) as {
        pubkey: string;
        created_at?: number;
        kind: number;
        tags: string[][];
        content: string;
      };
      const signed = await services.signingCore.signDraft({
        callerPubkey: caller,
        channel: "cvm",
        draft,
      });
      const out = SignedOutput.parse({
        signed_event_json: JSON.stringify(signed),
      });
      return { content: [], structuredContent: out };
    },
  );

  server.registerTool(
    "create_event_and_sign",
    {
      title: "Create Event And Sign",
      description: "User tool: build event template and sign",
      inputSchema: z.object({
        pubkey: z.string(),
        kind: z.number().int(),
        content: z.string(),
        tags: z.array(z.array(z.string())),
        created_at: z.number().int().optional(),
      }),
      outputSchema: SignedOutput,
    },
    async ({ pubkey, kind, content, tags, created_at }, extra) => {
      const caller = callerPubkey(extra);
      const signed = await services.signingCore.signDraft({
        callerPubkey: caller,
        channel: "cvm",
        draft: {
          pubkey: normalizePubkey(pubkey),
          kind,
          content,
          tags,
          created_at: created_at ?? unixNow(),
        },
      });
      const out = SignedOutput.parse({
        signed_event_json: JSON.stringify(signed),
      });
      return { content: [], structuredContent: out };
    },
  );

  return server;
}
