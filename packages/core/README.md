# @agent-mapae/core

Core Control Plane protocol for **agent-mapae** ([root README](../../README.md)).

## Responsibilities

- **Domain & Lifecycle**: `AgentIdentity`, `Sponsor`, `MapaeRecord`, strict lifecycle state machine (`requested -> provisioning -> active`, `active <-> suspended`, `active -> rotating -> active`, and terminal `revoked`), and computed projections (`isMapaeExpired`, `isMapaeUsable`, `summarizeCapabilities`).
- **Signing & Offline Verification**: `EdDSA` (Ed25519) default and opt-in post-quantum `ML-DSA-65` JWS issuance (`signMapaeToken`) and offline JWKS verification (`verifyMapaeToken`), plus version-aware online revocation.
- **HTTP Transport Helpers**: `createMapaeFetch` (outbound `Authorization: Mapae <token>` wrapper) and `verifyMapaeRequest` (incoming request header verifier).
- **Provider Contract & Coexistence**: `CapabilityProvider` interface (`provision`, `suspend`, `revoke`, `getStatus`), multi-provider `ProviderRegistry`, and resilient kill-switch `fanOutCapabilityAction`.
- **Control Plane**: `MapaeControlPlane` orchestrating issuance, provider-swap reissue, key rotation, suspend/resume, revoke, and audit logging.
- **A2A Agent Card**: `buildMapaeAgentCard` / `buildMapaeAgentCardExtension` publish Mapae identity in an [A2A v1.0](https://a2a-protocol.org/latest/specification/) Agent Card, and `verifyMapaeAgentCard` takes a peer's card plus its presented token to a verified result.

## A2A Mapae Extension (v1)

Extension URI: `https://github.com/jongsu253/agent-mapae/tree/main/packages/core#a2a-mapae-extension-v1` (`MAPAE_A2A_EXTENSION_URI`). It is declared in `capabilities.extensions[]` of an A2A v1.0 Agent Card, served at `/.well-known/agent-card.json` (and `/.well-known/agent.json` for pre-1.0 clients). A breaking change to `params` gets a new URI.

```json
{
  "uri": "https://github.com/jongsu253/agent-mapae/tree/main/packages/core#a2a-mapae-extension-v1",
  "description": "Agent carries a Mapae identity credential: ...",
  "required": false,
  "params": {
    "issuer": "https://mapae.example.org",
    "jwksUri": "https://mapae.example.org/.well-known/jwks.json",
    "mapaeId": "mapae_1a2b3c4d5e6f",
    "agentId": "agt_9f8e7d6c5b4a",
    "version": 2,
    "sponsor": { "organizationId": "org_acme", "sponsorId": "usr_1", "domain": "acme.example" },
    "algorithms": ["EdDSA"],
    "expiresAt": "2026-12-11T00:00:00.000Z",
    "publicKey": "ed25519:...",
    "tokenType": "mapae+jwt",
    "presentation": { "header": "Authorization", "scheme": "Mapae" }
  }
}
```

- **Non-secret only**: `params` carries identity and key discovery. It never carries the token, capability bindings, provider ids, or binding metadata.
- **Projection of current state**: the extension exists only while `isMapaeUsable(record)` is true. A suspended, revoked, rotating, or expired Mapae is omitted from the card instead of advertised with a status, because cached cards would keep showing a stale status. Verifiers still check revocation through `isRevoked` or `POST /v1/verify`.
- **Presentation**: the agent sends its token as `Authorization: Mapae <token>` (`createMapaeFetch`).
- **Card signatures**: the builder does not sign the card (A2A §8.4 JWS over RFC 8785 JCS) and drops `signatures` from the base card, since they would no longer match. Trust comes from the signed Mapae token and issuer pinning.

### Verifying a peer through its card

```ts
const result = await verifyMapaeAgentCard(peerCard, presentedToken, {
  trustedIssuers: ["https://mapae.example.org"],
});
if (!result.valid) console.warn(result.reason, result.detail);
```

`verifyMapaeAgentCard` rejects, in order:

| Reason                                 | When                                                                                                                                           |
| -------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `malformed_card` / `missing_extension` | The card is not an object, declares the extension twice, has invalid params, or has no Mapae extension.                                        |
| `untrusted_issuer`                     | `trustedIssuers` is set and does not list the card's issuer (checked before any fetch).                                                        |
| `insecure_jwks_uri`                    | `jwksUri` is not HTTPS, carries credentials, or is not on the issuer's origin. `allowLoopbackHttp` permits `http://localhost` for development. |
| `jwks_unavailable`                     | The JWKS fetch fails, redirects, times out (`timeoutMs`, 5 s), exceeds `maxJwksBytes` (64 KiB), or has no `keys`.                              |
| `verifyMapaeToken` reasons             | Signature, expiry, `issuer_mismatch` (token `iss` vs card issuer), or `revoked`.                                                               |
| `card_mismatch`                        | Token `sub` / `jti` differ from the card's `agentId` / `mapaeId`, or token `ver` is older than the card's `version` (reissued).                |

Without `trustedIssuers`, a valid result only proves the token matches the keys the card points to; pin the issuers you trust.
