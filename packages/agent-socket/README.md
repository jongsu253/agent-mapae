# @agent-mapae/agent-socket

ssh-agent-style local daemon for **agent-mapae** ([root README](../../README.md)). It owns an agent's raw secrets and answers narrow Holder-scoped requests over a Unix domain socket whose path is given by `MAPAE_SOCK`.

## Why

Without the daemon, the agent-side processes (MCP server, Holder CLI) hold `MAPAE_TOKEN` and `MAPAE_TOTP_SEED_<SERVICE>` in their own environment, so a compromised or prompt-injected agent process can read and exfiltrate them. With the daemon, those processes only know `MAPAE_SOCK`. The daemon returns one-time TOTP codes and signatures, never a TOTP seed or a private key.

## Running

```bash
# 1. Create the agent key pair once. Pass the printed ed25519:<x> as IssueMapaeRequest.publicKey.
agent-mapae agent keygen --out ~/.config/agent-mapae/agent.key

# 2. Start the daemon in an environment that holds the secrets (not the agent's shell).
MAPAE_TOKEN=... \
MAPAE_TOTP_SEED_GITHUB=... \
MAPAE_AGENT_KEY_FILE=~/.config/agent-mapae/agent.key \
MAPAE_SERVER_URL=https://mapae.example.org \
agent-mapae agent [--sock <path>]
# prints: MAPAE_SOCK=/tmp/agent-mapae-XXXX/agent.<pid>.sock; export MAPAE_SOCK; ...

# 3. Give the agent only MAPAE_SOCK.
MAPAE_SOCK=/tmp/agent-mapae-XXXX/agent.<pid>.sock agent-mapae-mcp
```

The daemon runs in the foreground (run it under a supervisor, in another terminal, or with `&`) and logs only to stderr. It removes the secret variables from its own environment after loading them. `SIGINT` / `SIGTERM` close the socket and unlink it.

| Variable                    | Required | Meaning                                                                     |
| --------------------------- | -------- | --------------------------------------------------------------------------- |
| `MAPAE_TOKEN`               | yes      | The agent's signed Mapae token.                                             |
| `MAPAE_TOTP_SEED_<SERVICE>` | no       | Base32 seed or `otpauth://totp/...` URI per service.                        |
| `MAPAE_AGENT_KEY_FILE`      | no       | PKCS#8 PEM Ed25519 private key (must be mode 0600). Enables `sign`.         |
| `MAPAE_SERVER_URL`          | no       | Control Plane base URL. Gated ops check live status with `POST /v1/verify`. |

## Socket Safety

- The parent directory is created with mode `0700` and must be owned by the current user with no group/other access; otherwise the daemon refuses to start. The default path is a fresh `mkdtemp` directory, like ssh-agent.
- The socket is `chmod 0600` after `listen`. The `0700` directory is what blocks other users during that window.
- If the path already exists: a live socket means another daemon is running, so it refuses to start; a stale socket (nothing listening) is replaced; any other file is never touched.

## Protocol

Newline-delimited JSON, one request per line, one response line per request, in order. A line is at most 64 KiB; a longer one gets a `message_too_large` error and the connection is closed. Malformed JSON and unknown ops get an error response and the connection keeps working. Idle connections close after 30 seconds.

```jsonc
// request
{ "id": 1, "op": "totp", "service": "github" }
// success
{ "id": 1, "ok": true, "result": { "service": "github", "code": "123456", "expiresInSeconds": 17 } }
// failure
{ "id": 1, "ok": false, "error": { "code": "unusable", "message": "Mapae token is expired" } }
```

| `op`         | Params                                  | Result                                                      | Gated |
| ------------ | --------------------------------------- | ----------------------------------------------------------- | ----- |
| `whoami`     | —                                       | Token claims summary, `status`, `usable`, agent `publicKey` | no    |
| `present`    | —                                       | `{ token, mapaeId, version, expiresAt }`                    | yes   |
| `totp`       | `service`                               | `{ service, code, expiresInSeconds }`                       | yes   |
| `sign`       | `context`, `data` (base64url, ≤ 16 KiB) | `{ alg: "EdDSA", context, publicKey, signature }`           | yes   |
| `public_key` | —                                       | `{ alg: "EdDSA", publicKey }`                               | no    |

Gated ops refuse with `unusable` when the token has expired or, with `MAPAE_SERVER_URL` set, when the Control Plane reports the Mapae revoked, suspended, or superseded, or cannot be reached (fail-closed). Error codes: `bad_request`, `unknown_op`, `message_too_large`, `unusable`, `not_configured`, `not_found`, `internal`. Error messages never contain secrets.

`present` returns the signed Mapae token on purpose: it is a bearer credential meant to be presented. The token, TOTP seeds, and private key otherwise stay in the daemon.

### Agent signatures (proof of possession)

`sign` proves the agent holds the private key behind `identity.publicKey`. The signed bytes are domain-separated:

```
"agent-mapae/agent-signature/v1\0" || context || 0x00 || data
```

`context` must match `/^[a-z0-9][a-z0-9._:-]{0,63}$/` and names the purpose (for example `a2a-handshake`), so a signature made for one purpose does not verify for another. Because the prefix contains a NUL byte, the signed bytes can never be a JWS signing input, so the socket cannot be used to mint Mapae tokens or other JWS messages. Verifiers use `verifyAgentSignature({ publicKey, context, data, signature })`. Put a verifier-chosen nonce in `data` to prevent replay.

## Library API

```ts
import { createMapaeSocketClient, startMapaeAgentDaemon } from "@agent-mapae/agent-socket";

const daemon = await startMapaeAgentDaemon({ socketPath, token, totpSeeds, agentPrivateKey });
const client = createMapaeSocketClient({ socketPath: process.env.MAPAE_SOCK! });
const { code } = await client.totp("github");
await daemon.close();
```

## Limits

- Any process running as the same OS user can connect to the socket and use it while the daemon runs (same as ssh-agent). The daemon stops a compromised agent from copying the raw seeds and private key out; it does not stop that process from requesting codes, signatures, or the token while it can reach the socket. Run the daemon as a different user, or in a separate container or sandbox, for a stronger boundary.
- There is no peer-credential check (it would need native code), no OS keychain integration, and no Windows named-pipe support.
- The token and seeds come from the daemon's environment, so whoever starts the daemon must keep them out of the agent's environment.
