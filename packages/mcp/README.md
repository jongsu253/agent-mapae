# @agent-mapae/mcp

Holder-only stdio MCP (Model Context Protocol) server for **agent-mapae** ([root README](../../README.md)).

## Security Boundary (Holder vs. Issuer)

This MCP server exposes **strictly Holder-scoped tools** for an autonomous agent. Administrative actions (`issue`, `reissue`, `suspend`, `revoke`, budget changes) remain exclusively on the Control Plane so an agent cannot self-escalate privileges or alter its own limits.

## Exposed Tools

- `mapae_whoami` — Inspect the agent's own Mapae identity, sponsor, status, and non-secret capability summaries.
- `mapae_present` — Retrieve the agent's active signed Mapae token for external presentation.
- `mapae_verify` — Verify a peer agent's Mapae token against the Control Plane JWKS.
- `mapae_get_totp` — Retrieve a 1-time 6-digit 2FA TOTP code for a bound service without exposing the raw TOTP seed.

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
- `MAPAE_SERVER_URL` or `MAPAE_JWKS_URL` _(for `mapae_verify`)_ — JWKS discovery for verifying peers.

Without the daemon, set:

- `MAPAE_TOKEN` — Signed Mapae token for the agent (required in live mode)
- `MAPAE_SERVER_URL` _(recommended)_ — Control Plane base URL for live status/revocation checks and JWKS discovery (`/.well-known/jwks.json`), or set `MAPAE_JWKS_URL`
- `MAPAE_TOTP_SEED_<SERVICE>` _(optional, e.g. `MAPAE_TOTP_SEED_GITHUB`)_ — Base32 seed or `otpauth://` URI used by `mapae_get_totp`
