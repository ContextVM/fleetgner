# AGENTS.md

## Project overview

[`fleetgner`](README.md) is a delegated Nostr signer that runs as an MCP server over ContextVM.

Core areas:

- entrypoint and transport setup in [`index.ts`](index.ts:1)
- RPC tool surface in [`src/cvm/server.ts`](src/cvm/server.ts:1)
- authorization/signing logic in [`src/signing/core.ts`](src/signing/core.ts:1)
- NIP-46 connection lifecycle in [`src/nip46/gateway.ts`](src/nip46/gateway.ts:1)
- SQLite schema and repositories in [`src/db/`](src/db/)

The current project priority is a **small, consistent, RPC-friendly API** with explicit security semantics.

## Working principles

- Prefer **small clean refactors** over compatibility layers.
- Keep the API surface reduced; do not add tools unless the UX benefit is clear.
- Favor explicit semantics over cleverness.
- Preserve the current vocabulary where possible:
  - `set` for idempotent create-or-update tools
  - `update` for update-only tools
  - `remove` for deletes
  - `list` for collection reads
  - `lookup` for single-record reads

## Security and authorization rules

- The real authorization boundary is [`SigningCore.signDraft()`](src/signing/core.ts:105).
- A signing request should only succeed when:
  - caller user exists and is enabled
  - target key exists and is enabled
  - grant exists and is enabled
  - all enabled policies allow the draft
- Grants with zero policies must not silently become unrestricted unless that behavior is explicitly intended.
- Disabled users, keys, or grants should block NIP-46 connectivity as early as reasonable.

## Code style guidelines

- Keep code focused and local; prefer small helpers over spreading logic across many files.
- Reuse existing helpers before introducing new abstractions.
- Keep error strings consistent and machine-friendly.
- Avoid partial semantic mismatches between tool names and behavior.
- Preserve normalization behavior for pubkeys via [`normalizePubkey()`](src/utils/nostr.ts:1) where relevant.

## Build and test commands

Run from the repository root:

- `bun test`
- `bun run build`
- `bun run format`

When making code changes, run at least [`bun test`](package.json:6). If types, imports, or public docs changed materially, also run [`bun run build`](package.json:7).

## Testing instructions

- Existing tests live in [`test/fleetgner-core.test.ts`](test/fleetgner-core.test.ts) and [`test/bootstrap.test.ts`](test/bootstrap.test.ts).
- Add or update tests when changing authorization behavior, repository persistence, bootstrap behavior, or connection lifecycle semantics.
- Prefer testing behavior at the smallest level that proves the contract.

## Documentation instructions

- Keep [`README.md`](README.md) aligned with the real implementation, not planned behavior.
- Document operator workflow and security-sensitive defaults clearly.
- If a tool name or contract changes, update README text in the same change.

## Prototype-specific guidance

- This project has not been released yet.
- Clean-cut schema changes are acceptable.
- Do not spend effort on migrations or deprecation layers unless explicitly requested.
- If a persistence field is no longer used, remove it rather than keeping dead compatibility baggage.

## Agent workflow expectations

- Read the nearest [`AGENTS.md`](AGENTS.md) before editing.
- Check for semantic consistency across [`src/cvm/server.ts`](src/cvm/server.ts), [`src/signing/core.ts`](src/signing/core.ts), [`src/nip46/gateway.ts`](src/nip46/gateway.ts), and [`README.md`](README.md) when changing behavior.
- Before finishing code changes, ensure tests pass.
- Keep final changes tight, simple, and straightforward.
