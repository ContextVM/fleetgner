import { z } from "zod";
import type { PolicyContext, PolicyDecision } from "./types";

export type Policy<TConfig = unknown> = {
  name: string;
  description: string;
  input: string;
  example: string;
  parseValue: (raw: string) => TConfig;
  configSchema: z.ZodType<TConfig>;
  validate: (ctx: PolicyContext, config: TConfig) => PolicyDecision;
};

const allowKindsSchema = z.object({ kinds: z.array(z.number().int()).min(1) });
const denyKindsSchema = z.object({ kinds: z.array(z.number().int()).min(1) });
const expiresAtSchema = z.object({ expiresAt: z.number().int().positive() });
const maxContentLengthSchema = z.object({
  max: z.number().int().nonnegative(),
});
const requireTagSchema = z.object({
  tag: z.string().min(1),
  value: z.string().optional(),
});

type AllowKindsConfig = z.infer<typeof allowKindsSchema>;
type DenyKindsConfig = z.infer<typeof denyKindsSchema>;
type ExpiresAtConfig = z.infer<typeof expiresAtSchema>;
type MaxContentLengthConfig = z.infer<typeof maxContentLengthSchema>;
type RequireTagConfig = z.infer<typeof requireTagSchema>;

export const BUILTIN_POLICIES: Policy[] = [
  {
    name: "allow_kinds",
    description:
      "Allow signing only when draft.kind is included in configured kinds",
    input: "Comma-separated integer kinds (e.g. 1,30078)",
    example: "1,30078",
    parseValue: (raw) => ({
      kinds: raw
        .split(",")
        .map((v) => Number(v.trim()))
        .filter((v) => Number.isFinite(v)),
    }),
    configSchema: allowKindsSchema,
    validate: (ctx, rawConfig) => {
      const config = allowKindsSchema.parse(rawConfig) as AllowKindsConfig;
      return config.kinds.includes(ctx.draft.kind)
        ? { allowed: true }
        : { allowed: false, reason: `kind ${ctx.draft.kind} not allowed` };
    },
  },
  {
    name: "deny_kinds",
    description: "Deny signing when draft.kind is included in configured kinds",
    input: "Comma-separated integer kinds (e.g. 4,1059)",
    example: "4,1059",
    parseValue: (raw) => ({
      kinds: raw
        .split(",")
        .map((v) => Number(v.trim()))
        .filter((v) => Number.isFinite(v)),
    }),
    configSchema: denyKindsSchema,
    validate: (ctx, rawConfig) => {
      const config = denyKindsSchema.parse(rawConfig) as DenyKindsConfig;
      return config.kinds.includes(ctx.draft.kind)
        ? { allowed: false, reason: `kind ${ctx.draft.kind} denied` }
        : { allowed: true };
    },
  },
  {
    name: "expires_at",
    description: "Deny signing after expiresAt unix timestamp",
    input: "Unix timestamp in seconds",
    example: "1893456000",
    parseValue: (raw) => ({ expiresAt: Number(raw.trim()) }),
    configSchema: expiresAtSchema,
    validate: (ctx, rawConfig) => {
      const config = expiresAtSchema.parse(rawConfig) as ExpiresAtConfig;
      return ctx.now > config.expiresAt
        ? { allowed: false, reason: "grant expired" }
        : { allowed: true };
    },
  },
  {
    name: "max_content_length",
    description: "Deny signing if content exceeds configured max length",
    input: "Non-negative integer maximum content length",
    example: "280",
    parseValue: (raw) => ({ max: Number(raw.trim()) }),
    configSchema: maxContentLengthSchema,
    validate: (ctx, rawConfig) => {
      const config = maxContentLengthSchema.parse(
        rawConfig,
      ) as MaxContentLengthConfig;
      return ctx.draft.content.length > config.max
        ? {
            allowed: false,
            reason: `content too long (${ctx.draft.content.length} > ${config.max})`,
          }
        : { allowed: true };
    },
  },
  {
    name: "require_tag",
    description: "Require at least one matching tag in event draft",
    input: "Tag key, optionally with value. Format: tag or tag:value",
    example: "p",
    parseValue: (raw) => {
      const [tag, ...rest] = raw.split(":");
      const value = rest.join(":");
      return {
        tag: (tag ?? "").trim(),
        value: value ? value.trim() : undefined,
      };
    },
    configSchema: requireTagSchema,
    validate: (ctx, rawConfig) => {
      const config = requireTagSchema.parse(rawConfig) as RequireTagConfig;
      const found = ctx.draft.tags.some((tag) => {
        if (!tag[0] || tag[0] !== config.tag) return false;
        if (config.value === undefined) return true;
        return tag[1] === config.value;
      });
      return found
        ? { allowed: true }
        : { allowed: false, reason: `missing required tag ${config.tag}` };
    },
  },
];

export class PolicyRegistry {
  private readonly byName = new Map<string, Policy>();

  constructor(policies: Policy[] = BUILTIN_POLICIES) {
    for (const policy of policies) {
      this.byName.set(policy.name, policy);
    }
  }

  get(name: string): Policy | undefined {
    return this.byName.get(name);
  }

  list(): Array<{
    name: string;
    description: string;
    input: string;
    example: string;
  }> {
    return [...this.byName.values()].map((policy) => ({
      name: policy.name,
      description: policy.description,
      input: policy.input,
      example: policy.example,
    }));
  }

  parseAndValidate(policyName: string, rawValue: string): unknown {
    const policy = this.get(policyName);
    if (!policy) {
      throw new Error(`unknown policy: ${policyName}`);
    }
    const parsed = policy.parseValue(rawValue);
    return policy.configSchema.parse(parsed);
  }
}
