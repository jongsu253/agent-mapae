# agent-mapae

Open identity, credential, and resource provisioning protocol for autonomous AI agents.

## Why Mapae (마패)?

In Joseon-era Korea, a **Mapae** was a royal medallion issued to dispatched agents:

- **Royal seal & serial ID** → Persistent agent identity and sponsoring organization verification
- **Number of horses engraved** → Delegated resource scope and budget limits
- **Postal station access** → Provisioned external capabilities (`email`, `phone`, `auth`, `wallet`, `verification`)
- **Return & revocation** → Reissue, rotation, and kill-switch revocation

## Architecture

1. **Control Plane (Source of Truth)**: Agent identity root, sponsor/organization binding, lifecycle state machine, signed Mapae tokens (`EdDSA` default, opt-in post-quantum `ML-DSA-65` via Node 24+), offline JWKS verification, and audit log.
2. **Pluggable Capability Providers**: Swappable external-vendor or self-hosted adapters behind `CapabilityProvider` (`provision`, `suspend`, `revoke`, `getStatus`).
3. **Agent Keychain (2FA & Secrets)**: Secrets and RFC 6238 TOTP 2FA seeds stay inside `AgentKeychain` (`SecretVault`), gated by `isMapaeUsable(record)` and wiped automatically on kill-switch revocation.

## Workspace Layout

- [`packages/core`](packages/core/README.md) (`@agent-mapae/core`): Control Plane source of truth — domain model, lifecycle state machine, `EdDSA` / `ML-DSA-65` JWKS crypto, multi-provider `ProviderRegistry`, and the A2A Agent Card Mapae extension.
- [`packages/providers-mock`](packages/providers-mock/README.md) (`@agent-mapae/providers-mock`): Zero-config in-memory capability providers with failure injection for local demos and E2E tests.
- [`packages/provider-email`](packages/provider-email/README.md) (`@agent-mapae/provider-email`): Domain-portable agent email provisioning and lifecycle routing (reference plugins: `Resend`, `AgentMail`, `SMTP+IMAP`).
- [`packages/provider-verification`](packages/provider-verification/README.md) (`@agent-mapae/provider-verification`): Sponsoring organization ownership verification (reference plugin: `DNS TXT`).
- [`packages/provider-phone`](packages/provider-phone/README.md) (`@agent-mapae/provider-phone`): Enterprise/AI telecom number allocation and release (reference plugin: `Korea AI Tel`).
- [`packages/provider-wallet`](packages/provider-wallet/README.md) (`@agent-mapae/provider-wallet`): Delegated spending limits, virtual card issuance, and freeze/cancel controls (reference plugin: `Stripe Issuing`).
- [`packages/provider-auth`](packages/provider-auth/README.md) (`@agent-mapae/provider-auth`): `AgentKeychain` (SecretVault + RFC 6238 TOTP 2FA) and external service identity connectors (reference plugins: `Infisical`, `HashiCorp Vault`, `GitHub`, `Slack`, `Linear`, `Notion`, `Google`).
- [`packages/agent-socket`](packages/agent-socket/README.md) (`@agent-mapae/agent-socket`): ssh-agent-style local daemon that keeps the agent's token, TOTP seeds, and private key out of agent-side processes and answers over the `MAPAE_SOCK` Unix socket (exfiltration resistance requires running it as a separate user or outside the agent's sandbox).
- [`packages/mcp`](packages/mcp/README.md) (`@agent-mapae/mcp`): Holder-only stdio MCP server exposing strictly non-admin agent tools (`mapae_whoami`, `mapae_challenge`, `mapae_present`, `mapae_verify`, `mapae_fetch`, `mapae_get_totp`).
- [`packages/cli`](packages/cli/README.md) (`@agent-mapae/cli`): Zero-config quickstart demo, Holder CLI (`whoami`, `verify`, `otp`, `agent`), `loadProvidersFromEnv`, and authenticated HTTP Control Plane server.
- [`skills/agent-mapae/SKILL.md`](skills/agent-mapae/SKILL.md): Agent skill guide for using Mapae via MCP, CLI, or `createMapaeFetch`.

## Quickstart Demo & Server (`mise` or Node >= 24)

```bash
mise install   # optional: installs Node 26 & pnpm 12.18.0 from mise.toml
pnpm install
pnpm check
pnpm demo
pnpm demo:pqc
pnpm serve
# Or load local provider settings from .env:
node --env-file=.env packages/cli/dist/bin.js serve
```

## Docker / Container Usage

Run the Control Plane HTTP server (`GET /health`, `GET /.well-known/jwks.json`, `POST /v1/mapae`, `POST /v1/verify`, lifecycle endpoints, `GET /v1/audit`):

```bash
docker compose up --build
```

Or build directly (use `MAPAE_API_KEY` or `MAPAE_ALLOW_UNAUTHENTICATED=true` when binding `0.0.0.0`):

```bash
docker build -t agent-mapae:local .
docker run -p 127.0.0.1:3700:3700 -e MAPAE_API_KEY=dev-secret --env-file .env.example agent-mapae:local
```

See [`.env.example`](./.env.example) for all Control Plane and provider environment variables. Unconfigured capabilities automatically fall back to mock providers. (`docker-compose.yml` passes `MAPAE_API_KEY` / `MAPAE_ALLOW_UNAUTHENTICATED` from your shell.)

## Security & Reference Status

- **Control Plane storage** defaults to memory. For a single server, configure [encrypted SQLite storage and recovery](packages/cli/README.md#storage-and-recovery) to retain keys, Mapae records, the keychain and audit history across restarts. Use TLS for network deployments.
- **Management API** binds to `127.0.0.1` by default. Configure a global administrator with `MAPAE_API_KEY`, scoped keys with `MAPAE_ORG_API_KEYS`, or both. Clients send `Authorization: Bearer <token>`.
- **Reference / experimental adapters**: External vendor plugins (`Resend`, `AgentMail`, `Korea AI Tel`, `Stripe Issuing`, `Infisical`, etc.) are reference adapters illustrating the `CapabilityProvider` contract — verify vendor API behavior against your target account before production deployment.

Release tags (`v*`) also publish multi-arch images (`linux/amd64`, `linux/arm64`) to GitHub Container Registry (`ghcr.io/<owner>/agent-mapae`) via `.github/workflows/release-image.yml`.

## Agent Holder Surfaces

Autonomous agents consume an issued Mapae through strictly **Holder-scoped** interfaces (separate from Issuer/Admin lifecycle controls):

1. **MCP Server** ([`packages/mcp`](packages/mcp/README.md)): Connect any MCP client via `node packages/mcp/dist/bin.js --demo` (`mapae_whoami`, `mapae_challenge`, `mapae_present`, `mapae_verify`, `mapae_fetch`, `mapae_get_totp`).
2. **Holder CLI & Skill** ([`packages/cli`](packages/cli/README.md), [`SKILL.md`](skills/agent-mapae/SKILL.md)): `pnpm --filter @agent-mapae/cli exec agent-mapae whoami`, `verify <token> --jwks <path-or-url>`, `otp <service>` (or `node packages/cli/dist/bin.js ...`).
3. **Agent Daemon** ([`packages/agent-socket`](packages/agent-socket/README.md)): Run `agent-mapae agent --secrets-file <file>` and give the agent only `MAPAE_SOCK`. The MCP server and the `whoami` / `otp` commands then ask the daemon, which returns codes and signatures but never a seed or private key. To stop a compromised agent from stealing the raw secrets, the daemon and its files must be out of the agent's reach (a different OS user, or outside the agent's sandbox). Same-user mode is only a convenience: a same-user process can read the files and use the socket.
4. **HTTP Transport Helpers** ([`packages/core`](packages/core/README.md)): Use `createMapaeFetch({ getToken, sign })` to attach `Authorization: Mapae <token>` and a single-use, per-request `Mapae-Proof` signed by the agent key, and `verifyMapaeRequest(request, { jwks, origin, replayStore })` on receiving services, so a service that receives a Mapae cannot reuse it ([request proof rules](packages/core/README.md#mapae-request-proof-v1)).
5. **A2A Agent Card** ([`packages/core`](packages/core/README.md#a2a-mapae-extension-v1)): Publish the Mapae issuer, JWKS URI, and identity as an A2A v1.0 extension with `buildMapaeAgentCard`, and verify a peer from its card with `verifyMapaeAgentCard(card, token, { trustedIssuers })`. With the `agentCards` option, the HTTP server serves cards at `/a2a/:mapaeId/.well-known/agent-card.json`.

## Quick Example

> Note: Workspace packages are currently consumed directly from this repository workspace (`pnpm install && pnpm build`) prior to npm publication.

```ts
import { MapaeControlPlane, verifyMapaeToken } from "@agent-mapae/core";
import { createMockProviderRegistry } from "@agent-mapae/providers-mock";

const controlPlane = new MapaeControlPlane({
  issuer: "https://mapae.example.org",
  providers: createMockProviderRegistry(),
  // Optional post-quantum signing (Node >= 24):
  // signingAlgorithm: "ML-DSA-65",
});

const { record, token } = await controlPlane.issue({
  name: "Zero",
  sponsor: {
    organizationId: "org_acme",
    sponsorId: "usr_alice",
    domain: "acme.example",
  },
  actorId: "usr_alice",
  capabilities: ["email", "wallet", "verification"],
});

const verified = await verifyMapaeToken(token, {
  jwks: controlPlane.getJwks(),
  expectedIssuer: "https://mapae.example.org",
});
```
