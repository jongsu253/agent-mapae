# agent-mapae

Open identity, credential, and resource provisioning protocol for autonomous AI agents.

## Why Mapae (마패)?

In Joseon-era Korea, a **Mapae** was a royal medallion issued to dispatched agents:

- **Royal seal & serial ID** → Persistent agent identity and sponsoring organization verification
- **Number of horses engraved** → Delegated resource scope and budget limits
- **Postal station access** → Provisioned external capabilities (`email`, `phone`, `auth`, `wallet`, `verification`)
- **Return & revocation** → Reissue, rotation, and kill-switch revocation

## Architecture

1. **Control Plane (Source of Truth)**: Agent identity root, sponsor/organization binding, lifecycle state machine, Ed25519 signed Mapae tokens, offline JWKS verification, and audit log.
2. **Pluggable Capability Providers**: Swappable external-vendor or self-hosted adapters behind `CapabilityProvider` (`provision`, `suspend`, `revoke`, `getStatus`).

## Workspace Layout

- [`packages/core`](packages/core) (`@agent-mapae/core`): Domain types, lifecycle state machine, Ed25519 JWKS crypto, provider registry, and `MapaeControlPlane`.
- [`packages/providers-mock`](packages/providers-mock) (`@agent-mapae/providers-mock`): Zero-config in-memory capability providers and end-to-end lifecycle tests.

## Quick Example

```ts
import { MapaeControlPlane, verifyMapaeToken } from "@agent-mapae/core";
import { createMockProviderRegistry } from "@agent-mapae/providers-mock";

const controlPlane = new MapaeControlPlane({
  issuer: "https://mapae.example.org",
  providers: createMockProviderRegistry(),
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

## Local Development

```bash
pnpm install
pnpm check
```
