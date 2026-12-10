# @agent-mapae/agent-socket

ssh-agent-style local daemon for **agent-mapae** ([root README](../../README.md)). It owns an agent's raw secrets and answers narrow Holder-scoped requests over a Unix domain socket whose path is given by `MAPAE_SOCK`.

## What It Guarantees

**Always:** agent-side processes (MCP server, Holder CLI) no longer carry `MAPAE_TOKEN`, TOTP seeds, or the agent private key in their own environment, memory, or the environments of processes they spawn. They only know `MAPAE_SOCK`. The socket never returns a TOTP seed or a private key; it returns one-time codes, domain-separated signatures, and the token (a bearer credential meant to be presented).

**Only with a separate user or sandbox:** resistance to a compromised or prompt-injected agent that actively hunts for the raw secrets holds only when the daemon process, its secrets file, and its key file are out of that agent's reach. Run the daemon as a different OS user, or outside the agent's container or sandbox, and expose only the socket to the agent. This is the requirement for the exfiltration guarantee, not an optional hardening step.

**Same-user mode is a convenience mode.** When the daemon and the agent run as the same OS user, a process of that user can still:

- read the secrets file and the key file;
- read the daemon's start-time environment block (`ps eww`, `/proc/<pid>/environ`) if secrets were given through the environment;
- connect to the socket and request codes, signatures, and the token while the daemon runs, like ssh-agent.

## Running (separate user, recommended)

```bash
# As the daemon user (here: mapae-agent), never the agent's user:
# 1. Create the agent key pair once. Pass the printed ed25519:<x> as IssueMapaeRequest.publicKey.
agent-mapae agent keygen --out /home/mapae-agent/agent.key

# 2. Write the secrets file (dotenv format, owned by the daemon user, mode 0600).
install -m 600 /dev/null /home/mapae-agent/agent.env
cat > /home/mapae-agent/agent.env <<'ENV'
MAPAE_TOKEN=eyJ...
MAPAE_TOTP_SEED_GITHUB=JBSWY3DPEHPK3PXP
MAPAE_AGENT_KEY_FILE=/home/mapae-agent/agent.key
MAPAE_SERVER_URL=https://mapae.example.org
ENV

# 3. Run the daemon in the foreground under a supervisor (systemd, launchd, a container),
#    on a socket path in a directory the agent's user can reach but not list or modify.
agent-mapae agent --secrets-file /home/mapae-agent/agent.env --sock /run/mapae-agent/agent.sock

# 4. Give the agent only MAPAE_SOCK.
MAPAE_SOCK=/run/mapae-agent/agent.sock agent-mapae-mcp
```

The daemon stays in the foreground and logs only to stderr. It prints ssh-agent-style `MAPAE_SOCK=...; export MAPAE_SOCK;` lines on stdout, but because it does not fork, `eval "$(agent-mapae agent ...)"` would hang. Pass a known `--sock` path and set `MAPAE_SOCK` to it, or redirect stdout to a file and source that file after it is written. `SIGINT`, `SIGTERM`, and `SIGHUP` close the socket and unlink it. Because `SIGHUP` also stops it, `nohup` does not keep it alive after the terminal closes; run it under a supervisor instead.

The socket directory must be owned by the daemon's user with mode `0700`, so another user cannot connect. To let the agent's user connect, a separate-user deployment usually puts the socket in a directory owned by the daemon user and exposes it with filesystem ACLs or a container bind mount. Setting that up is up to the deployment.

The secrets file and the key file must be regular files owned by the user running the daemon, with no group or other access. Otherwise the daemon refuses to start.

| Setting                     | Where                       | Meaning                                                                                         |
| --------------------------- | --------------------------- | ----------------------------------------------------------------------------------------------- |
| `MAPAE_TOKEN`               | secrets file (required)     | The agent's signed Mapae token.                                                                 |
| `MAPAE_TOTP_SEED_<SERVICE>` | secrets file                | Base32 seed or `otpauth://totp/...` URI per service. Names must not collide after upper-casing. |
| `MAPAE_AGENT_KEY_FILE`      | secrets file or environment | PKCS#8 PEM Ed25519 private key file (mode 0600). Enables `sign`.                                |
| `MAPAE_SERVER_URL`          | secrets file or environment | Control Plane base URL. Without it only token expiry is checked, and the daemon warns at start. |

**Environment compatibility mode.** Without `--secrets-file`, `MAPAE_TOKEN` and `MAPAE_TOTP_SEED_*` are read from the daemon's environment. The daemon prints a warning, because the kernel keeps the start-time environment readable to same-user processes for the daemon's lifetime even after the variables are removed from `process.env`. With `--secrets-file`, secret variables in the environment are ignored and also trigger a warning.

## Socket Safety

- The parent directory is created with mode `0700` and must be owned by the current user with no group/other access; otherwise the daemon refuses to start. Without `--sock`, the CLI uses a fresh `mkdtemp` directory, like ssh-agent.
- The daemon binds a temporary name in that directory, sets it to `0600`, then hard-links it to the final path. `link` refuses to overwrite, so a socket that appears meanwhile is never replaced. On close it unlinks the path only if it is still the same file (device and inode).
- If the path already exists: a live socket means another daemon is running, so it refuses to start; a stale socket (nothing listening) is replaced; any other file is never touched.

## Protocol

Newline-delimited JSON, one request per line, one response line per request, in order. Malformed JSON and unknown ops get an error response and the connection keeps working.

Resource limits (all configurable in `startMapaeAgentDaemon`):

- A line is at most 64 KiB (`maxMessageBytes`), and at most one line plus one 64 KiB socket read is buffered per connection. Going over gets a `message_too_large` error, and the connection is destroyed once the error is flushed.
- Each connection is served one request at a time. The daemon stops reading from a connection while a request is in flight and while a response waits for the client to read, so a client that sends without reading only blocks itself. A client may half-close after sending (`printf ... | nc -U`); it still gets every response before the daemon ends the connection.
- Connections beyond 32 (`maxConnections`) get a `too_many_connections` error and are closed.
- A request line must be complete within 10 seconds of its first byte (`requestTimeoutMs`), so trickled bytes cannot hold a connection open. A connection with no traffic closes after 30 seconds (`idleTimeoutMs`).
- The Control Plane check times out after 5 seconds (`serverTimeoutMs`), and a timeout fails closed.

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

Gated ops refuse with `unusable` when the token has expired. When `MAPAE_SERVER_URL` is set, they also refuse unless the Control Plane answers `valid: true`, so revoked, suspended, or superseded Mapaes, unreachable or slow servers, and malformed answers all fail closed. Without `MAPAE_SERVER_URL`, only expiry is checked. Error codes: `bad_request`, `unknown_op`, `message_too_large`, `too_many_connections`, `unusable`, `not_configured`, `not_found`, `internal`. Error messages never contain secrets.

`present` returns the signed Mapae token on purpose: it is a bearer credential meant to be presented.

### Agent signatures (proof of possession)

`sign` proves the agent holds the private key behind `identity.publicKey`. The signed bytes are domain-separated:

```
"agent-mapae/agent-signature/v1\0" || context || 0x00 || data
```

`context` must match `/^[a-z0-9][a-z0-9._:-]{0,63}$/` and names the purpose (for example `a2a-handshake`), so a signature made for one purpose does not verify for another. Because the prefix contains a NUL byte, the signed bytes can never be a JWS signing input, so the socket cannot be used to mint Mapae tokens or other JWS messages. Verifiers use `verifyMapaePossession({ claims, context, data, signature })` with `claims` from a successful token or Agent Card verification: it checks the signature against the key the issuer bound into the token (`cnf`), so the key comes from the issuer, not from the peer. `verifyAgentSignature({ publicKey, context, data, signature })` checks against a key you already trust. Put a verifier-chosen nonce in `data` to prevent replay. These verifiers live in `@agent-mapae/core` and are re-exported here. The `http-request` context is reserved for [Mapae request proofs](../core/README.md#mapae-request-proof-v1) (pass `client.sign` to `createMapaeFetch`), and `peer-identity` for [peer proofs](../core/README.md#mapae-peer-proof-v1) (pass it to `createMapaePeerProof`).

## Library API

```ts
import { createMapaeSocketClient, startMapaeAgentDaemon } from "@agent-mapae/agent-socket";

const daemon = await startMapaeAgentDaemon({ socketPath, token, totpSeeds, agentPrivateKey });
const client = createMapaeSocketClient({ socketPath: process.env.MAPAE_SOCK! });
const { code } = await client.totp("github");
await daemon.close();
```

## Limits

- See [What It Guarantees](#what-it-guarantees): protection against an agent that hunts for the raw secrets requires the daemon to run as a different user or outside the agent's sandbox. In same-user mode, a same-user process can read the secrets file and key file, read the environment block if environment mode was used, and use the socket.
- Anyone who can connect to the socket can use it while the daemon runs, like ssh-agent.
- There is no peer-credential check (it would need native code), no OS keychain integration, and no Windows named-pipe support.
