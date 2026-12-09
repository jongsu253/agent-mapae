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

- [`packages/core`](packages/core) (`@agent-mapae/core`): Domain types, lifecycle state machine, `EdDSA` / `ML-DSA-65` JWKS crypto, provider registry, and `MapaeControlPlane`.
- [`packages/providers-mock`](packages/providers-mock) (`@agent-mapae/providers-mock`): Zero-config in-memory capability providers and end-to-end lifecycle tests.
- [`packages/provider-email`](packages/provider-email/README.md) (`@agent-mapae/provider-email`): Reference email adapters (**Resend**, **AgentMail**, **SMTP+IMAP**) with portable custom-domain addressing.
- [`packages/provider-verification`](packages/provider-verification/README.md) (`@agent-mapae/provider-verification`): **DNS TXT** organization domain verification (`_agent-mapae.<domain>`).
- [`packages/provider-phone`](packages/provider-phone/README.md) (`@agent-mapae/provider-phone`): **Korea AI Tel** phone number provisioning adapter.
- [`packages/provider-wallet`](packages/provider-wallet/README.md) (`@agent-mapae/provider-wallet`): **Stripe Issuing** virtual card & spending-controls wallet adapter.
- [`packages/provider-auth`](packages/provider-auth/README.md) (`@agent-mapae/provider-auth`): `AgentKeychain` (SecretVault + RFC 6238 TOTP 2FA) and developer service / secrets plugins (**Infisical**, **HashiCorp Vault**, **GitHub**, **Slack**, **Linear**, **Notion**, **Google**).
- [`packages/cli`](packages/cli) (`@agent-mapae/cli`): Zero-config 3-minute quickstart demo, `loadProvidersFromEnv`, and HTTP Control Plane server.

## Quickstart Demo & Server (Node >= 24)

```bash
pnpm install
pnpm check
pnpm demo
pnpm demo:pqc
pnpm serve
```

## Docker / Container Usage

Run the Control Plane HTTP server (`GET /health`, `GET /.well-known/jwks.json`, `POST /v1/mapae`, `POST /v1/verify`, lifecycle endpoints, `GET /v1/audit`):

```bash
docker compose up --build
```

Or build directly:

```bash
docker build -t agent-mapae:local .
docker run -p 127.0.0.1:3700:3700 --env-file .env.example agent-mapae:local
```

See [`.env.example`](./.env.example) for all Control Plane and provider environment variables. Unconfigured capabilities automatically fall back to mock providers.

## Security & Reference Status

- **In-memory reference Control Plane**: The built-in HTTP server stores signing keys, Mapae records, and audit logs in memory. Back it with persistent storage and TLS before production use.
- **Authenticated management API**: `agent-mapae serve` binds to `127.0.0.1` by default and refuses to start with real providers unless `MAPAE_API_KEY` is configured (`Authorization: Bearer <token>`).
- **Reference / experimental adapters**: External vendor plugins (`Resend`, `AgentMail`, `Korea AI Tel`, `Stripe Issuing`, `Infisical`, etc.) are reference adapters illustrating the `CapabilityProvider` contract — verify vendor API behavior against your target account before production deployment.

Release tags (`v*`) also publish multi-arch images (`linux/amd64`, `linux/arm64`) to GitHub Container Registry (`ghcr.io/<owner>/agent-mapae`) via `.github/workflows/release-image.yml`.

## Quick Example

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
