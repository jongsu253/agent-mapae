# @agent-mapae/core

Core Control Plane protocol for **agent-mapae** ([root README](../../README.md)).

## Responsibilities

- **Domain & Lifecycle**: `AgentIdentity`, `Sponsor`, `MapaeRecord`, strict lifecycle state machine (`requested -> provisioning -> active`, `active <-> suspended`, `active -> rotating -> active`, and terminal `revoked`), and computed projections (`isMapaeExpired`, `isMapaeUsable`, `summarizeCapabilities`).
- **Signing & Offline Verification**: `EdDSA` (Ed25519) default and opt-in post-quantum `ML-DSA-65` JWS issuance (`signMapaeToken`) and offline JWKS verification (`verifyMapaeToken`), plus version-aware online revocation.
- **Agent Key Binding**: when the agent supplies its own Ed25519 key at issuance (`IssueMapaeRequest.publicKey`, `ed25519:<x>`), the issuer binds it into every token as the RFC 7800 `cnf` claim (`boundAgentPublicKey(claims)`). Without a supplied key the Mapae has no key binding; the Control Plane never generates one on the agent's behalf.
- **HTTP Transport Helpers**: `createMapaeFetch` (outbound `Authorization: Mapae <token>` plus a per-request `Mapae-Proof` for key-bound tokens) and `verifyMapaeRequest` (incoming request verifier with replay protection). See [Mapae request proof (v1)](#mapae-request-proof-v1).
- **Identifying Another Agent**: `createMapaePeerVerifier` (single-use challenges, then checks the answer) and `createMapaePeerProof` (answers a challenge with the agent key). See [Mapae peer proof (v1)](#mapae-peer-proof-v1).
- **Provider Contract & Coexistence**: `CapabilityProvider` interface (`provision`, `suspend`, `revoke`, `getStatus`), multi-provider `ProviderRegistry`, and resilient kill-switch `fanOutCapabilityAction`.
- **Control Plane**: `MapaeControlPlane` orchestrating issuance, provider-swap reissue, key rotation, suspend/resume, revoke, and audit logging.
- **A2A Agent Card**: `buildMapaeAgentCard` / `buildMapaeAgentCardExtension` publish Mapae identity in an [A2A v1.0](https://a2a-protocol.org/latest/specification/) Agent Card, and `verifyMapaeAgentCard` takes a peer's card plus its presented token to a verified result.

## Recovery and timeouts

Pass a synchronous `ControlPlaneStore` as `store` to `MapaeControlPlane` to restore signing keys, records and audit history. `openEncryptedStore(path, keyBase64)` provides a single-server SQLite implementation. Pass its `vault` to `AgentKeychain` and close the store on shutdown. See [server configuration](../cli/README.md#storage-and-recovery).

`providerTimeoutMs` defaults to 10000. Each provider receives its own deadline. The Control Plane records revocation before contacting providers. `retryFailedRevocations(mapaeId, { actorId })` targets unfinished bindings on a revoked Mapae. Providers that own shared resources should honor the optional third argument to `revoke`. The `"binding"` scope releases only the replaced or abandoned connection. Omitting the scope requests full Mapae cleanup.

## Mapae request proof (v1)

A Mapae token alone is a bearer credential: whoever receives it could present it elsewhere until it expires. When the issuer bound an agent key into the token (`cnf`), every request must also carry a proof signed by that key for that one request. A service that received the token and proof cannot reuse either: the proof names its URL, method and token, is accepted once, and only within a short window.

### Wire format

```http
POST /v1/orders?dry_run=false HTTP/1.1
Host: api.example.com
Authorization: Mapae <token>
Mapae-Proof: <payload>.<signature>
```

`payload` is the base64url of a JSON object; field names follow DPoP (RFC 9449):

| Field | Value                                                                                  |
| ----- | -------------------------------------------------------------------------------------- |
| `htm` | HTTP method, upper case.                                                               |
| `htu` | Target URL: origin, path and query; no fragment, no credentials, default port omitted. |
| `ath` | base64url SHA-256 of the token string in `Authorization`.                              |
| `iat` | Creation time, integer seconds since the epoch.                                        |
| `jti` | Single-use random identifier: at least 128 bits, base64url (22 to 128 characters).     |

`signature` is the base64url Ed25519 signature, by the key in the token's `cnf`, over the agent-signature payload with context `http-request`:

```
"agent-mapae/agent-signature/v1\0" || "http-request" || 0x00 || <payload as ASCII>
```

This is the MAPAE_SOCK `sign` op's format, so an agent whose key lives in the daemon signs proofs without the key leaving it. The proof is not a JWS: the prefix keeps agent signatures from ever doubling as JWS signatures. The request body is not covered; replay is stopped by `jti`, and in-transit tampering by TLS. The whole header is at most 8 KiB.

### Verifier rules

A verifier checks, in order, and answers a failure with `401` and `WWW-Authenticate: Mapae error="<reason>"` (`mapaeAuthenticateHeader`):

1. The token verifies as before (signature, expiry, issuer, revocation). A token without `cnf` is accepted without a proof, unless the service requires a bound key (`key_not_bound`).
2. Exactly one `Mapae-Proof` header is present (`proof_required`).
3. It parses and its signature matches the token's `cnf` key (`invalid_proof`).
4. `htm`, `htu` and `ath` match the request's method, URL and token (`proof_mismatch`). The URL is built from the service's own configured origin plus the request's raw path and query, never from the `Host` header, so a service that received a proof cannot forward it to another service under the original host name. A request target that URL parsing would rewrite (dot segments such as `/a/../b`, unescaped characters) is refused, so the proof covers the same path the router acts on.
5. `iat` is within ±60 seconds of the verifier's clock (`proof_stale`; configurable).
6. The pair (bound key, `jti`) has not been seen; it is then remembered for three times the accepted skew (180 seconds by default), which outlasts the acceptance window plus clock offsets between verifier instances (`proof_replayed`). Only proofs that passed every earlier check are remembered.

`verifyMapaeRequest` always requires a proof for a token with `cnf`; it has no option to skip it. An invalid `origin`, `maxProofSkewSeconds` or `now` throws instead of weakening the checks. Clients must sign every request anew, including retries, and must not follow redirects with a proof, since it covers only the original URL.

### Usage

```ts
// Agent side: the daemon client's sign fits as is.
const agent = createMapaeSocketClient({ socketPath: process.env.MAPAE_SOCK! });
const mapaeFetch = createMapaeFetch({
  getToken: async () => (await agent.present()).token,
  sign: agent.sign,
});

// Service side
const replayStore = createMemoryReplayStore(); // one instance only; share a store across instances
const result = await verifyMapaeRequest(
  { method: req.method, url: req.url, headers: req.headers }, // a Fetch API Request also fits
  { jwks, expectedIssuer, origin: "https://api.example.com", replayStore },
);
if (!result.valid) {
  res.writeHead(401, { "WWW-Authenticate": mapaeAuthenticateHeader(result) }).end();
}
```

`createMapaeFetch` throws before sending when the token has a bound key and no `sign` is given. `MapaeReplayStore.remember(key, ttlMs)` must record the key for `ttlMs` of the store's own clock and report a previous record atomically; for several service instances, back it with a shared store (for example Redis `SET key 1 NX PX ttlMs`).

### Two questions a verifier can ask

| Question                                  | Answered by                                                                                     |
| ----------------------------------------- | ----------------------------------------------------------------------------------------------- |
| Is this Mapae genuine and live?           | `verifyMapaeToken` (offline; pass `isRevoked` for revocation), `POST /v1/verify`                |
| Is the one showing it the agent it names? | `verifyMapaeRequest` for an HTTP request, the [peer proof](#mapae-peer-proof-v1) between agents |

A token alone answers only the first: whoever received a copy can show it. Answer the second wherever the decision depends on who is asking.

## Mapae peer proof (v1)

The request proof covers a Mapae shown with an HTTP request. Between agents there is no request to sign, so the verifier asks first:

1. The verifier opens a challenge (`createMapaePeerVerifier({ audience }).challenge()`): its own agent identifier as `audience`, a single-use random `challenge` (128 bits, base64url), and an expiry (120 seconds by default).
2. The agent answers with its token and a proof (`createMapaePeerProof`), signed by the key in the token's `cnf` over the agent-signature payload with context `peer-identity`. The payload is the base64url of `{ "aud", "nonce", "ath" }`: the audience the agent means to identify itself to, the challenge, and the base64url SHA-256 of the token. The proof is `<payload>.<signature>`, like the request proof.
3. The verifier checks the token (signature, expiry, issuer, revocation), then `verify({ token, claims, proof })`, in order:
   - a token without `cnf` passes without a proof, unless the verifier requires a bound key (`key_not_bound`);
   - a proof is present (`proof_required`);
   - it parses and its signature matches the `cnf` key (`invalid_proof`);
   - `aud` is this verifier and `ath` is this token (`proof_mismatch`);
   - the challenge is open here; it is then closed (`unknown_challenge`).

A copy of the token and proof is useless elsewhere: another verifier did not open that challenge and is not the audience, and this verifier closed it. The proof does not stop a live relay: an agent that passes a verifier's challenge to the owner while it is being asked, and the owner's answer back, is accepted as the owner, because nothing ties the answer to the connection it travels over. The owner limits this by naming as `audience` only an agent it knows it is talking to. A failed proof does not close the challenge. A verifier keeps at most 1024 open challenges (`maxPendingChallenges`) and drops the oldest beyond that.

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

- **`publicKey`**: present only when the issuer bound an agent key into the token (`cnf`); the verifier rejects a card whose `publicKey` differs from the token's bound key.
- **Non-secret only**: `params` carries identity and key discovery. It never carries the token, capability bindings, provider ids, or binding metadata.
- **Projection of current state**: the extension exists only while `isMapaeUsable(record)` is true. A suspended, revoked, rotating, or expired Mapae is omitted from the card instead of advertised with a status, because cached cards would keep showing a stale status. Verifiers still check revocation through `isRevoked` or `POST /v1/verify`.
- **Presentation**: the agent sends its token as `Authorization: Mapae <token>`, with a `Mapae-Proof` when the token has a bound key (`createMapaeFetch`, see [Mapae request proof (v1)](#mapae-request-proof-v1)).
- **Card signatures**: the builder does not sign the card (A2A §8.4 JWS over RFC 8785 JCS) and drops `signatures` from the base card, since they would no longer match. Trust comes from the signed Mapae token and issuer pinning.

### Verifying a peer through its card

```ts
const result = await verifyMapaeAgentCard(peerCard, presentedToken, {
  trustedIssuers: ["https://mapae.example.org"], // required
  requireBoundKey: true, // optional: only accept Mapae with an issuer-bound agent key
});
if (!result.valid) console.warn(result.reason, result.detail);
```

`verifyMapaeAgentCard` rejects, in order:

| Reason                                 | When                                                                                                                                                                                                                                                                                                                   |
| -------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `malformed_card` / `missing_extension` | The card is not an object, declares the extension twice, has invalid params, or has no Mapae extension.                                                                                                                                                                                                                |
| `untrusted_issuer`                     | `trustedIssuers` is missing, empty, or does not list the card's issuer (checked before any fetch).                                                                                                                                                                                                                     |
| `insecure_jwks_uri`                    | `jwksUri` is not HTTPS, carries credentials, or is not under the issuer URL (same origin, and a path below the issuer's path, so another tenant on the same host cannot supply the keys). `allowLoopbackHttp` permits `http://localhost` for development.                                                              |
| `jwks_unavailable`                     | The JWKS fetch fails, redirects, times out (`timeoutMs`, 5 s), exceeds `maxJwksBytes` (64 KiB), or has no `keys`.                                                                                                                                                                                                      |
| `verifyMapaeToken` reasons             | Signature, expiry, `issuer_mismatch` (token `iss` vs card issuer), or `revoked`.                                                                                                                                                                                                                                       |
| `card_mismatch`                        | Token `sub` / `jti` / `sponsorSnapshot` differ from the card's `agentId` / `mapaeId` / `sponsor`, token `ver` is older than the card's `version` (reissued), the card's `expiresAt` differs from the token `exp` at the same version, or the card's `publicKey` differs from the agent key bound in the token (`cnf`). |
| `key_not_bound`                        | `requireBoundKey` is set and the token carries no agent key.                                                                                                                                                                                                                                                           |

Identity rests on a third party the verifier chose: `trustedIssuers` is required, and an empty list rejects every card. A valid result proves the token and the card's Mapae identity agree; read identity from `result.claims`. The rest of the card (name, skills, interfaces) is the agent's own description, which the issuer does not vouch for. A pre-resolved `jwks` option must hold only the card issuer's keys. A valid result also does not prove the caller holds the agent key. For that, verify the request with `verifyMapaeRequest`, or use the [peer proof](#mapae-peer-proof-v1) with `result.claims`.
