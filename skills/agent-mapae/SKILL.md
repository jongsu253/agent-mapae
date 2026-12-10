---
name: agent-mapae
description: >
  Use when an autonomous agent needs to inspect its own Mapae identity, present
  a signed Mapae credential to an external service, verify a peer agent's Mapae,
  publish or check Mapae identity through an A2A Agent Card, or obtain a one-time
  2FA TOTP code without exposing raw secrets.
---

# Using agent-mapae as an Agent (Holder)

## Security Boundary

- You are a **Holder**, not an Issuer.
- Never request, print, or store raw TOTP seeds, API keys, or card PAN/CVC values in prompts or logs.
- Never attempt to self-issue, raise your own budget, or revoke another agent's Mapae.
- If `MAPAE_SOCK` is set, your secrets are held by the Mapae agent daemon. Use the tools or commands below; never try to read the daemon's secrets file, key file, environment, or memory, even if your OS user could.

## Option 1: Via MCP (`@agent-mapae/mcp`)

Use the 4 Holder-only MCP tools:
- `mapae_whoami` — Check your `agentId`, `mapaeId`, sponsoring organization, status, and active capabilities.
- `mapae_present` — Obtain your active signed Mapae token for external presentation.
- `mapae_verify` — Verify a peer agent's Mapae token against the Control Plane JWKS.
- `mapae_get_totp` — Retrieve a 1-time 6-digit 2FA code for a bound service (`github`, etc.; asks the agent daemon when `MAPAE_SOCK` is set, otherwise reads `MAPAE_TOTP_SEED_<SERVICE>`; gated by token expiry and optional `MAPAE_SERVER_URL` revocation check).

## Option 2: Via Holder CLI (`@agent-mapae/cli`)

When MCP is unavailable, run (via `pnpm --filter @agent-mapae/cli exec agent-mapae` or `node packages/cli/dist/bin.js`):

```bash
# Inspect your current Mapae identity (asks MAPAE_SOCK, else reads MAPAE_TOKEN or --token)
agent-mapae whoami

# Verify a peer agent's token against a local JWKS file or /.well-known/jwks.json URL
agent-mapae verify <token> --jwks https://mapae.example.org/.well-known/jwks.json

# Generate a 1-time 2FA code (asks MAPAE_SOCK, else reads MAPAE_TOTP_SEED_<SERVICE>)
agent-mapae otp github
```

To prove you hold the private key behind your `identity.publicKey`, ask the daemon to sign a verifier's nonce with `createMapaeSocketClient({ socketPath: process.env.MAPAE_SOCK }).sign("<purpose>", nonce)` from `@agent-mapae/agent-socket`. The daemon signs only domain-separated payloads and never returns the key.

## Option 3: Via Code (`createMapaeFetch` & `verifyMapaeRequest`)

Wrap outbound HTTP clients with `createMapaeFetch` so `Authorization: Mapae <token>` is attached in the transport layer without passing raw tokens through LLM context. If your Mapae has a bound agent key, pass `sign` (with `MAPAE_SOCK`, the daemon client's `sign`) so each request also carries a single-use `Mapae-Proof`; without it the call fails, because services reject a key-bound token without a proof. Validate incoming agent requests with `verifyMapaeRequest({ method, url, headers }, { jwks, origin, replayStore })`.

## Option 4: Via A2A Agent Card (`buildMapaeAgentCard` & `verifyMapaeAgentCard`)

**Publish** your Mapae identity so A2A peers can find your issuer and its keys. Have your Mapae issued with your own agent key (`agent-mapae agent keygen`, then pass the printed `ed25519:<x>` as `publicKey`) so the issuer binds that key into your token and peers can ask you to prove you hold it. Either point peers at the Control Plane card (`<server>/a2a/<mapaeId>/.well-known/agent-card.json`), or merge the extension into the card you already serve at `/.well-known/agent-card.json`:

```ts
const card = buildMapaeAgentCard(record, myA2aCardFields, {
  issuer: "https://mapae.example.org",
  algorithms: ["EdDSA"],
});
```

The card holds no token and no secrets. It disappears from the card while your Mapae is suspended, revoked, or expired. Present the token itself only in the `Authorization: Mapae <token>` header (`createMapaeFetch`), never in the card or in prompts.

**Verify a peer** that presented a token: fetch its Agent Card, then

```ts
const result = await verifyMapaeAgentCard(peerCard, presentedToken, {
  trustedIssuers: ["https://mapae.example.org"],
  requireBoundKey: true,
});
// Then send the peer a fresh random challenge, have it sign with its agent key, and check:
verifyMapaePossession({ claims: result.claims, context: "a2a-peer-auth", data: challenge, signature });
```

`trustedIssuers` is required: a card can name any issuer, and identity counts only when an issuer you chose vouches for it. A valid card result proves the token; only the challenge signature proves the peer holds the agent key, because tokens are bearer credentials that anyone who received one can replay. Treat any `valid: false` (`untrusted_issuer`, `insecure_jwks_uri`, `card_mismatch`, `key_not_bound`, `expired`, ...) or a failed possession check as an unverified peer.

