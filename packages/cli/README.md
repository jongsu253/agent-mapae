# @agent-mapae/cli

CLI, environment bootstrap, and HTTP Control Plane server for **agent-mapae** ([root README](../../README.md)).

## Commands

- `demo [--pqc]`: Runs the zero-config lifecycle walkthrough (`issue -> offline verify -> provider swap & reissue -> key rotation -> kill-switch revoke`).
- `serve [--port 3700] [--host 127.0.0.1] [--issuer ...] [--pqc] [--a2a-cards]`: Starts the HTTP Control Plane server using `loadProvidersFromEnv()` (see [`.env.example`](../../.env.example)).
- `whoami [--token <jwt>]`: Inspects claims in a Mapae token (asks the agent daemon when `MAPAE_SOCK` is set and `--token` is not given).
- `verify <token> --jwks <path-or-url> [--issuer <url>]`: Verifies a Mapae token against a JWKS file or URL.
- `otp <service> [--env <VAR_NAME>]`: Generates a 1-time 2FA TOTP code from an environment seed, or from the agent daemon when `MAPAE_SOCK` is set and `--env` is not given.
- `agent --secrets-file <path> [--sock <path>]`: Runs the [Mapae agent daemon](../agent-socket/README.md) in the foreground. It reads `MAPAE_TOKEN` and `MAPAE_TOTP_SEED_<SERVICE>` from an owner-only (`0600`) dotenv secrets file; `MAPAE_AGENT_KEY_FILE` and `MAPAE_SERVER_URL` may come from that file or the environment. It prints `MAPAE_SOCK=...; export MAPAE_SOCK;` lines; because it does not fork, pass a known `--sock` path rather than `eval`-ing its output. Without `--secrets-file` it falls back to reading secrets from the environment, with a warning.
- `agent keygen --out <path>`: Writes a new Ed25519 agent private key (mode 0600) and prints its `ed25519:<x>` public key for `IssueMapaeRequest.publicKey`.

## HTTP Endpoints

- Public: `GET /health`, `GET /.well-known/jwks.json`, `POST /v1/verify`, A2A Agent Cards (below)
- Protected by `MAPAE_API_KEY` (`Authorization: Bearer <token>`): `POST /v1/mapae`, `GET /v1/mapae/:id`, `POST /v1/mapae/:id/{reissue,suspend,resume,revoke}`, `GET /v1/audit`

## A2A Agent Cards

Card routes are off unless `createMapaeHttpServer` gets an `agentCards` option; `serve --a2a-cards` (or `MAPAE_A2A_CARDS=true`) enables the per-Mapae routes. When on, the server issues many agents' Mapae, so each usable Mapae gets its own public, read-only card, and the root well-known paths are served only when the server represents a single agent:

- `GET /a2a/:mapaeId/.well-known/agent-card.json` (and `.../agent.json`): card for one Mapae.
- `GET /.well-known/agent-card.json` and `GET /.well-known/agent.json`: card for `agentCards.wellKnownMapaeId`; `404` when it is not set.

Cards carry the [Mapae A2A extension](../core/README.md#a2a-mapae-extension-v1) with `jwksUri` = `<issuer>/.well-known/jwks.json`. A suspended, revoked, rotating, expired, or unknown Mapae returns `404`. Responses send `ETag` (answering `If-None-Match` with `304`) and `Cache-Control: max-age` capped by `agentCards.maxAgeSeconds` (60) and the Mapae's remaining lifetime; caches may keep serving a card that long after a suspend or revoke, so verifiers still check revocation. Anyone who knows a mapaeId can read its card and learn whether it is currently usable. Cards never include capability bindings, binding metadata, or audit data, which stay behind the authenticated `GET /v1/mapae/:id` and `GET /v1/audit`.

The reference server hosts no A2A endpoint, so the default card is identity-only (`supportedInterfaces: []`, no skills). Pass `agentCards.resolveCardBase(record)` to `createMapaeHttpServer` to supply the agent's real A2A fields.
