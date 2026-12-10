# AGENTS.md — Contributor & Agent Guide

This file defines the architecture, invariants, and verification workflow for **agent-mapae** so both human contributors and AI coding agents can contribute safely and consistently.

## Mission

`agent-mapae` is an open identity, credential, and resource provisioning protocol for autonomous AI agents.
Inspired by the Joseon-era *Mapae* medallion, an agent receives a single verifiable credential backed by a sponsoring organization, while underlying communication, authentication, and budget capabilities are provisioned through swappable providers.

## Architectural Invariants

1. **Control Plane is the source of truth**: Persistent agent identity (`agentId`), sponsor/organization binding, Mapae lifecycle state machine, Ed25519 signing keys, and audit logs live in the Control Plane.
2. **Capability Providers are swappable adapters**: `email`, `phone`, `auth`, `wallet`, and `verification` sit behind a thin `CapabilityProvider` contract (`provision`, `suspend`, `revoke`, `getStatus`). Replacing an external vendor with a self-hosted adapter must not change the agent's identity.
3. **Offline-first verification**: Issued Mapae tokens use `EdDSA` (Ed25519) by default or opt-in post-quantum `ML-DSA-65` (via Node 24+ `node:crypto`), verifiable offline against a public JWKS document with an optional revocation hook.
4. **Partial-failure resilience**: Each capability binding tracks its own status (`pending`, `active`, `suspended`, `failed`, `revoked`). A failing or missing provider must never block Mapae issuance, suspension, or revocation.
5. **Kill-switch fan-out**: Suspending or revoking a Mapae propagates across all bound capability providers via `Promise.allSettled`, recording per-provider outcomes and errors.
6. **Identifier portability**: Organization-owned domains and namespaces stay decoupled from underlying capability providers.
7. **Minimal runtime dependencies**: Prefer Node.js built-ins (`node:crypto`, `fetch`, `node:dns/promises`) for runtime code; keep dev tooling strictly in `devDependencies`.

## Domain Modeling Rules

- **Snapshots vs. Projections**:
  - Store immutable snapshots for issuance-time facts (`MapaeTokenClaims`, `sponsorSnapshot`, `capabilitiesSnapshot`, `AuditEvent`).
  - Compute projections (`isMapaeExpired`, `isMapaeUsable`, `summarizeCapabilities`) from current state — never store redundant boolean flags.
- **Lifecycle Invariants**: Enforce allowed state transitions strictly (`revoked` is terminal and cannot transition to any other state).
- **Configurable Policies**: Keep operational parameters (token TTL, key rotation cadence) configurable via options rather than hardcoded constants.

## Workspace Layout

- `packages/core` (`@agent-mapae/core`) — Domain model, lifecycle state machine, `EdDSA` / `ML-DSA-65` signing & JWKS verification, `CapabilityProvider` registry, and `MapaeControlPlane`.
- `packages/providers-mock` (`@agent-mapae/providers-mock`) — Zero-config in-memory capability providers and end-to-end lifecycle tests.
- `packages/provider-email` (`@agent-mapae/provider-email`) — Reference email adapters (`Resend`, `AgentMail`, `SMTP+IMAP`).
- `packages/provider-verification` (`@agent-mapae/provider-verification`) — DNS TXT organization domain verification adapter.
- `packages/provider-phone` (`@agent-mapae/provider-phone`) — Korea AI Tel (`koreaaitel.com`) phone provisioning adapter.
- `packages/provider-wallet` (`@agent-mapae/provider-wallet`) — Stripe Issuing virtual card & spending-controls wallet adapter.
- `packages/provider-auth` (`@agent-mapae/provider-auth`) — `AgentKeychain` (SecretVault + RFC 6238 TOTP 2FA) and developer service connectors (`Infisical`, `HashiCorp Vault`, `GitHub`, `Slack`, `Linear`, `Notion`, `Google`).
- `packages/agent-socket` (`@agent-mapae/agent-socket`) — ssh-agent-style local daemon that holds an agent's token, TOTP seeds, and Ed25519 private key and answers Holder-scoped requests (`whoami`, `present`, `totp`, `sign`, `public_key`) over the `MAPAE_SOCK` Unix socket, plus its client.
- `packages/mcp` (`@agent-mapae/mcp`) — Holder-only stdio MCP server (`mapae_whoami`, `mapae_challenge`, `mapae_present`, `mapae_verify`, `mapae_fetch`, `mapae_get_totp`), backed by `MAPAE_SOCK` or `MAPAE_TOKEN`.
- `packages/cli` (`@agent-mapae/cli`) — Zero-config quickstart demo (`pnpm demo`, `pnpm demo:pqc`), Holder CLI (`whoami`, `verify`, `otp`, `agent`), and HTTP Control Plane server (`pnpm serve`).

## Commands & Completion Gate

```bash
pnpm install
pnpm check
```

`pnpm check` runs `oxfmt --check`, `oxlint --deny-warnings`, `pnpm typecheck`, `pnpm build`, and `pnpm test` (Vitest) across all workspace packages and **must pass with zero failures** before committing or opening a PR. Run `pnpm fmt` to auto-format files, `pnpm test:watch` for watch mode, and `pnpm test:coverage` for V8 coverage.

## Contribution Conventions

- **TypeScript ESM (`NodeNext`)**: All relative imports must include the `.js` extension (e.g., `import { ... } from "./types.js";`).
- **Tests required**: Add or update Vitest suites for all state transitions, cryptographic verification paths, and partial-failure / kill-switch edge cases.
- **Repository hygiene**: Never commit secrets, credentials, or scratch/planning notes. Track roadmap items and design tasks in GitHub Issues and Milestones.
- **Plugin & 3-tier documentation convention**: Place vendor/service adapters under `packages/provider-<kind>/src/plugins/<vendor>/{index.ts,README.md}`. Keep capability principles in `packages/provider-<kind>/README.md` with a concise plugin link table, and keep vendor links, env vars, and vendor constraints in the plugin's `README.md` without duplicating parent content.
