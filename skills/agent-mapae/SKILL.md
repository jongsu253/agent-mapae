---
name: agent-mapae
description: >
  Use when an autonomous agent needs to inspect its own Mapae identity, present
  a signed Mapae credential to an external service, verify a peer agent's Mapae,
  or obtain a one-time 2FA TOTP code without exposing raw secrets.
---

# Using agent-mapae as an Agent (Holder)

## Security Boundary

- You are a **Holder**, not an Issuer.
- Never request, print, or store raw TOTP seeds, API keys, or card PAN/CVC values in prompts or logs.
- Never attempt to self-issue, raise your own budget, or revoke another agent's Mapae.

## Option 1: Via MCP (`@agent-mapae/mcp`)

Use the 4 Holder-only MCP tools:
- `mapae_whoami` — Check your `agentId`, `mapaeId`, sponsoring organization, status, and active capabilities.
- `mapae_present` — Obtain your active signed Mapae token for external presentation.
- `mapae_verify` — Verify a peer agent's Mapae token against the Control Plane JWKS.
- `mapae_get_totp` — Retrieve a 1-time 6-digit 2FA code for a bound service (`github`, etc.; reads `MAPAE_TOTP_SEED_<SERVICE>` in live mode, supporting Base32 or `otpauth://` URIs, gated by `MAPAE_TOKEN` expiry and optional `MAPAE_SERVER_URL` revocation check).

## Option 2: Via Holder CLI (`@agent-mapae/cli`)

When MCP is unavailable, run (via `pnpm --filter @agent-mapae/cli exec agent-mapae` or `node packages/cli/dist/bin.js`):

```bash
# Inspect your current Mapae identity (reads MAPAE_TOKEN or --token)
agent-mapae whoami

# Verify a peer agent's token against a local JWKS file or /.well-known/jwks.json URL
agent-mapae verify <token> --jwks https://mapae.example.org/.well-known/jwks.json

# Generate a 1-time 2FA code from env (reads MAPAE_TOTP_SEED_<SERVICE>)
agent-mapae otp github
```

## Option 3: Via Code (`createMapaeFetch` & `verifyMapaeRequest`)

Wrap outbound HTTP clients with `createMapaeFetch` so `Authorization: Mapae <token>` is attached in the transport layer without passing raw tokens through LLM context, and validate incoming agent requests with `verifyMapaeRequest(req.headers, { jwks })`.
