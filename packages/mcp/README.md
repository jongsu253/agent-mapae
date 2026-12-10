# @agent-mapae/mcp

Holder-only stdio MCP (Model Context Protocol) server for **agent-mapae** ([root README](../../README.md)).

## Security Boundary (Holder vs. Issuer)

This MCP server exposes **strictly Holder-scoped tools** for an autonomous agent. Administrative actions (`issue`, `reissue`, `suspend`, `revoke`, budget changes) remain exclusively on the Control Plane so an agent cannot self-escalate privileges or alter its own limits.

## Exposed Tools

- `mapae_whoami` — Inspect the agent's own Mapae identity, sponsor, status, and non-secret capability summaries.
- `mapae_challenge` — Start identifying another agent: a single-use challenge, naming this agent as its audience, to send to it.
- `mapae_present` — Show this agent's Mapae in answer to another agent's challenge (`audience`, `challenge`). The token and proof are accepted by that agent only, once. The Mapae is never returned without a proof; a Mapae without an agent key is not shown at all, since a copy of it would identify its holder just as well.
- `mapae_verify` — Identify another agent from the token and proof it showed: the token must be genuine and live (signature, expiry, issuer, revocation via the Control Plane), and it must be bound to an agent key and answer one of this server's challenges ([Mapae peer proof](../core/README.md#mapae-peer-proof-v1)). A Mapae without an agent key is refused (`key_not_bound`).
- `mapae_fetch` — Send an HTTP request as this agent to an origin listed in `MAPAE_FETCH_ORIGINS`. The token, and a request proof for a key-bound Mapae, are attached without being shown. Redirects are returned, not followed; the response body is cut at 64 KiB; a request times out after 30 seconds.
- `mapae_get_totp` — Retrieve a 1-time 6-digit 2FA TOTP code for a bound service without exposing the raw TOTP seed.

## Identifying Another Agent

1. The checking agent calls `mapae_challenge` and sends the result to the other agent.
2. The other agent calls `mapae_present` with that `audience` and `challenge`, and sends back `token` and `proof`.
3. The checking agent calls `mapae_verify` with both. `valid: true` means the Mapae is live and bound to an agent key, and the agent that answered holds that key.

The answer is tied to the challenge, not to the conversation it travels over: an agent that passes a challenge on to the owner and the answer back, while it is being asked, is accepted as the owner. Name as `audience` only an agent you know you are talking to.

Answering needs the agent key, so a key-bound Mapae works through `MAPAE_SOCK` with the daemon's key; `MAPAE_TOKEN` mode holds no key and refuses to show or send a key-bound Mapae.

## MCP Client Configuration (Demo Mode)

```json
{
  "mcpServers": {
    "agent-mapae": {
      "command": "node",
      "args": ["packages/mcp/dist/bin.js", "--demo"]
    }
  }
}
```

For live environments, omit `--demo`. The server fails closed unless `MAPAE_SOCK` or `MAPAE_TOKEN` is set.

Preferred: run the [Mapae agent daemon](../agent-socket/README.md) (`agent-mapae agent`) and set only:

- `MAPAE_SOCK` — Path of the daemon's Unix socket. The token and TOTP seeds are not in the MCP server's environment or memory; the server checks the socket at startup and exits if it is unreachable. See the daemon README for which deployment keeps them out of the agent's reach entirely.
- `MAPAE_FETCH_ORIGINS` _(for `mapae_fetch`)_ — Comma-separated origins `mapae_fetch` may call, such as `https://api.example.com`. Unset, it calls none.
- `MAPAE_SERVER_URL` _(for `mapae_verify`)_ — Control Plane base URL: JWKS discovery and revocation checks for peers. `MAPAE_JWKS_URL` overrides the JWKS location.

Without the daemon, set:

- `MAPAE_TOKEN` — Signed Mapae token for the agent (required in live mode)
- `MAPAE_SERVER_URL` _(recommended; required for `mapae_verify`)_ — Control Plane base URL for live status/revocation checks and JWKS discovery (`/.well-known/jwks.json`); `MAPAE_JWKS_URL` overrides the JWKS location
- `MAPAE_TOTP_SEED_<SERVICE>` _(optional, e.g. `MAPAE_TOTP_SEED_GITHUB`)_ — Base32 seed or `otpauth://` URI used by `mapae_get_totp`
