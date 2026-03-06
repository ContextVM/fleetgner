import { finalizeEvent, type VerifiedEvent, validateEvent } from "nostr-tools";
import type { Repositories } from "../db/repositories";
import { Keyring } from "../keys/keyring";
import { PolicyRegistry } from "../policy/registry";
import type { SigningChannel, UnsignedNostrEvent } from "../policy/types";
import { logger } from "../utils/logger";

export type SigningRequest = {
  callerPubkey: string;
  channel: SigningChannel;
  draft: UnsignedNostrEvent;
};

export class SigningDeniedError extends Error {
  constructor(public readonly reason: string) {
    super(reason);
    this.name = "SigningDeniedError";
  }
}

function deny(reason: string): never {
  throw new SigningDeniedError(reason);
}

function now(): number {
  return Math.floor(Date.now() / 1000);
}

function ensureUnsignedDraftShape(
  draft: UnsignedNostrEvent,
): UnsignedNostrEvent {
  if (
    !draft.pubkey ||
    typeof draft.kind !== "number" ||
    !Array.isArray(draft.tags) ||
    typeof draft.content !== "string"
  ) {
    deny("invalid_draft_shape");
  }

  const normalized: UnsignedNostrEvent = {
    ...draft,
    created_at: draft.created_at ?? now(),
  };

  const eventLike = {
    ...normalized,
    id: "",
    sig: "",
  };

  if (!validateEvent(eventLike)) {
    deny("invalid_nip01_event");
  }

  return normalized;
}

export class SigningCore {
  constructor(
    private readonly repos: Repositories,
    private readonly keyring: Keyring,
    private readonly policyRegistry: PolicyRegistry,
  ) {}

  private evaluatePolicies(ctx: {
    callerPubkey: string;
    targetKeyPubkey: string;
    channel: SigningChannel;
    draft: UnsignedNostrEvent;
    policies: Array<{ policy_key: string; enabled: number; value: string }>;
  }): void {
    for (const policyRecord of ctx.policies) {
      if (!policyRecord.enabled) continue;
      const policyName = policyRecord.policy_key;

      const policy = this.policyRegistry.get(policyName);
      if (!policy) {
        deny(`unknown_policy:${policyName}`);
      }

      const parsed = this.policyRegistry.parseAndValidate(
        policyName,
        policyRecord.value,
      );

      const decision = policy.validate(
        {
          channel: ctx.channel,
          callerPubkey: ctx.callerPubkey,
          targetKeyPubkey: ctx.targetKeyPubkey,
          draft: ctx.draft,
          now: now(),
        },
        parsed,
      );

      if (!decision.allowed) {
        deny(`policy_deny:${policyName}:${decision.reason}`);
      }
    }
  }

  async signDraft(request: SigningRequest): Promise<VerifiedEvent> {
    const draft = ensureUnsignedDraftShape(request.draft);
    const targetKeyPubkey = draft.pubkey;

    const user = this.repos.users.get(request.callerPubkey);
    if (!user || !user.enabled) {
      deny("user_not_found_or_disabled");
    }

    const key = this.repos.keys.get(targetKeyPubkey);
    if (!key || !key.enabled) {
      deny("key_not_found_or_disabled");
    }

    const grant = this.repos.grants.get(request.callerPubkey, targetKeyPubkey);
    if (!grant || !grant.enabled) {
      logger.warn("signing_denied", {
        callerPubkey: request.callerPubkey,
        targetKeyPubkey,
        channel: request.channel,
        reason: "grant_not_enabled",
      });
      deny("grant_not_enabled");
    }

    const policies = this.repos.policies.listByGrant(
      request.callerPubkey,
      targetKeyPubkey,
    );

    if (policies.length === 0 && !grant.allow_unrestricted) {
      logger.warn("signing_denied", {
        callerPubkey: request.callerPubkey,
        targetKeyPubkey,
        channel: request.channel,
        reason: "grant_not_ready_requires_policy_or_allow_unrestricted",
      });
      deny("grant_not_ready_requires_policy_or_allow_unrestricted");
    }

    this.evaluatePolicies({
      callerPubkey: request.callerPubkey,
      targetKeyPubkey,
      channel: request.channel,
      draft,
      policies,
    });

    const nsecHex = await this.keyring.getSecretByRef(key.secret_ref);
    const secret = Uint8Array.from(Buffer.from(nsecHex, "hex"));
    logger.info("signing_succeeded", {
      callerPubkey: request.callerPubkey,
      targetKeyPubkey,
      channel: request.channel,
      kind: draft.kind,
    });
    return finalizeEvent(
      {
        ...draft,
        created_at: draft.created_at ?? now(),
      },
      secret,
    );
  }
}
