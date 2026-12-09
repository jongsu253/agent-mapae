# agent-mapae

Open identity, credential, and resource provisioning protocol for autonomous AI agents.

## Why Mapae (마패)?

In Joseon-era Korea, a **Mapae** was a royal medallion issued to dispatched agents:

- **Royal seal & serial ID** → Persistent agent identity and sponsoring organization verification
- **Number of horses engraved** → Delegated resource scope and budget limits
- **Postal station access** → Provisioned external capabilities (email, phone, auth, wallet)
- **Return & revocation** → Reissue, rotation, and kill-switch revocation

## Architecture

1. **Control Plane (Source of Truth)**: Agent identity root, sponsor/organization binding, lifecycle state machine, signed Mapae & offline verification, and audit log.
2. **Pluggable Capability Providers**: Swappable external-vendor or self-hosted adapters for `email`, `phone`, `auth`, `wallet`, and `verification`.

## Workspace Layout

- [`packages/core`](packages/core) (`@agent-mapae/core`): Core domain types, lifecycle helpers, and the `CapabilityProvider` contract.

## Local Development

```bash
pnpm install
pnpm check
```
