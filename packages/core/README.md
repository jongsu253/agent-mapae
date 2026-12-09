# @agent-mapae/core

Core Control Plane protocol for **agent-mapae** ([root README](../../README.md)).

## Responsibilities

- **Domain & Lifecycle**: `AgentIdentity`, `Sponsor`, `MapaeRecord`, strict lifecycle state machine (`requested -> provisioning -> active`, `active <-> suspended`, `active -> rotating -> active`, and terminal `revoked`), and computed projections (`isMapaeExpired`, `isMapaeUsable`, `summarizeCapabilities`).
- **Signing & Offline Verification**: `EdDSA` (Ed25519) default and opt-in post-quantum `ML-DSA-65` JWS issuance (`signMapaeToken`) and offline JWKS verification (`verifyMapaeToken`), plus version-aware online revocation.
- **HTTP Transport Helpers**: `createMapaeFetch` (outbound `Authorization: Mapae <token>` wrapper) and `verifyMapaeRequest` (incoming request header verifier).
- **Provider Contract & Coexistence**: `CapabilityProvider` interface (`provision`, `suspend`, `revoke`, `getStatus`), multi-provider `ProviderRegistry`, and resilient kill-switch `fanOutCapabilityAction`.
- **Control Plane**: `MapaeControlPlane` orchestrating issuance, provider-swap reissue, key rotation, suspend/resume, revoke, and audit logging.
