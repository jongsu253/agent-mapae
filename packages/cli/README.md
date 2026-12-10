# @agent-mapae/cli

CLI, environment bootstrap, and HTTP Control Plane server for **agent-mapae** ([root README](../../README.md)).

## Commands

- `demo [--pqc]`: Runs the zero-config lifecycle walkthrough (`issue -> offline verify -> provider swap & reissue -> key rotation -> kill-switch revoke`).
- `serve [--port 3700] [--host 127.0.0.1] [--issuer ...] [--pqc]`: Starts the HTTP Control Plane server using `loadProvidersFromEnv()` (see [`.env.example`](../../.env.example)).
- `whoami [--token <jwt>]`: Inspects claims in a Mapae token (asks the agent daemon when `MAPAE_SOCK` is set and `--token` is not given).
- `verify <token> --jwks <path-or-url> [--issuer <url>]`: Verifies a Mapae token against a JWKS file or URL.
- `otp <service> [--env <VAR_NAME>]`: Generates a 1-time 2FA TOTP code from an environment seed, or from the agent daemon when `MAPAE_SOCK` is set and `--env` is not given.
- `agent --secrets-file <path> [--sock <path>]`: Runs the [Mapae agent daemon](../agent-socket/README.md) in the foreground. It reads `MAPAE_TOKEN` and `MAPAE_TOTP_SEED_<SERVICE>` from an owner-only (`0600`) dotenv secrets file; `MAPAE_AGENT_KEY_FILE` and `MAPAE_SERVER_URL` may come from that file or the environment. It prints `MAPAE_SOCK=...; export MAPAE_SOCK;` lines; because it does not fork, pass a known `--sock` path rather than `eval`-ing its output. Without `--secrets-file` it falls back to reading secrets from the environment, with a warning.
- `agent keygen --out <path>`: Writes a new Ed25519 agent private key (mode 0600) and prints its `ed25519:<x>` public key for `IssueMapaeRequest.publicKey`.

## HTTP Endpoints

- Public: `GET /health`, `GET /.well-known/jwks.json`, `POST /v1/verify`
- Protected by `MAPAE_API_KEY` (`Authorization: Bearer <token>`): `POST /v1/mapae`, `GET /v1/mapae/:id`, `POST /v1/mapae/:id/{reissue,suspend,resume,revoke}`, `GET /v1/audit`
