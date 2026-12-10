# @agent-mapae/cli

CLI, environment bootstrap, and HTTP Control Plane server for **agent-mapae** ([root README](../../README.md)).

## Commands

- `demo [--pqc]`: Runs the zero-config lifecycle walkthrough (`issue -> offline verify -> provider swap & reissue -> key rotation -> kill-switch revoke`).
- `serve [--port 3700] [--host 127.0.0.1] [--issuer ...] [--pqc]`: Starts the HTTP Control Plane server using `loadProvidersFromEnv()` (see [`.env.example`](../../.env.example)).
- `whoami [--token <jwt>]`: Inspects claims in a Mapae token.
- `verify <token> --jwks <path-or-url> [--issuer <url>]`: Verifies a Mapae token against a JWKS file or URL.
- `otp <service> [--env <VAR_NAME>]`: Generates a 1-time 2FA TOTP code from an environment seed.

## HTTP Endpoints

- Public: `GET /health`, `GET /.well-known/jwks.json`, `POST /v1/verify`, A2A Agent Cards (below)
- Protected by `MAPAE_API_KEY` (`Authorization: Bearer <token>`): `POST /v1/mapae`, `GET /v1/mapae/:id`, `POST /v1/mapae/:id/{reissue,suspend,resume,revoke}`, `GET /v1/audit`

## A2A Agent Cards

The server issues many agents' Mapae, so each usable Mapae gets its own public, read-only card, and the root well-known paths are served only when the server represents a single agent:

- `GET /a2a/:mapaeId/.well-known/agent-card.json` (and `.../agent.json`): card for one Mapae.
- `GET /.well-known/agent-card.json` and `GET /.well-known/agent.json`: card for `agentCards.wellKnownMapaeId`; `404` when it is not set.

Cards carry the [Mapae A2A extension](../core/README.md#a2a-mapae-extension-v1) with `jwksUri` = `<issuer>/.well-known/jwks.json`. A suspended, revoked, rotating, expired, or unknown Mapae returns `404`. Responses send `ETag` (answering `If-None-Match` with `304`) and `Cache-Control: max-age` capped by `agentCards.maxAgeSeconds` (300) and the Mapae's remaining lifetime. Cards never include capability bindings, binding metadata, or audit data, which stay behind the authenticated `GET /v1/mapae/:id` and `GET /v1/audit`.

The reference server hosts no A2A endpoint, so the default card is identity-only (`supportedInterfaces: []`, no skills). Pass `agentCards.resolveCardBase(record)` to `createMapaeHttpServer` to supply the agent's real A2A fields.
