# Security Policy

## Supported Algorithms

- **Default**: `EdDSA` (`Ed25519`, 64-byte signatures, `OKP` JWK)
- **Post-Quantum (Opt-In)**: `ML-DSA-65` (FIPS 204, `AKP` JWK via Node.js 24+ `node:crypto`)

All tokens are verified offline against the Control Plane's JWKS document (`/.well-known/jwks.json`) with strict `alg` matching to prevent algorithm-confusion attacks.

## Secret & Keychain Handling

- Raw credentials, API keys, card PAN/CVC values, and 2FA TOTP seeds must **never** be stored in `MapaeRecord`, `CapabilityBinding.metadata`, signed token claims, or `AuditEvent` payloads.
- Long-lived secrets and 2FA seeds belong exclusively in an `AgentKeychain` (`SecretVault`), gated by `isMapaeUsable(record)`, and purged on `revoke`.

## Agent Daemon (`MAPAE_SOCK`) Threat Model

- **Always true:** `agent-mapae agent` (`@agent-mapae/agent-socket`) holds an agent's Mapae token, TOTP seeds, and Ed25519 private key, so agent-side processes (MCP server, Holder CLI) do not carry them in their own environment, memory, or child-process environments; they need only `MAPAE_SOCK`. The socket returns one-time codes, domain-separated signatures, and the token (a bearer credential meant for presentation), never a TOTP seed or private key.
- **Requirement for the exfiltration guarantee:** a compromised agent that actively hunts for the raw secrets is stopped only when the daemon process, its secrets file, and its key file are out of that agent's reach: the daemon runs as a different OS user, or outside the agent's container or sandbox, with only the socket exposed.
- **Same-user mode is a convenience mode.** When the daemon runs as the agent's OS user, any process of that user can read the secrets file and the key file, can read the daemon's start-time environment block (`ps eww`, `/proc/<pid>/environ`) if secrets were given through the environment, and can connect to the socket and request codes, signatures, and the token while the daemon runs, like `ssh-agent`. The daemon warns when secrets come from the environment; `--secrets-file` (dotenv, owner-only `0600`) is the documented way to start it.
- **Status gating:** expired tokens are always refused. Revoked, suspended, or superseded Mapaes are refused only when `MAPAE_SERVER_URL` is set; then anything but an explicit `valid: true` from `POST /v1/verify`, including a timeout, fails closed. Without it the daemon checks only expiry and warns at start.
- The socket directory is `0700` and owned by the daemon's user, and the socket is `0600`, which keeps other OS users out unless the deployment deliberately grants access. Per-connection backpressure, a connection cap, and request deadlines keep one client from exhausting the daemon.
- Agent signatures cover `"agent-mapae/agent-signature/v1\0" || context || 0x00 || data`, so they cannot be confused with JWS signing inputs (such as Mapae tokens) or with signatures made for another `context`.
- Not covered: OS keychain storage, peer-credential checks, and Windows named pipes.

## HTTP Control Plane Deployment

- `agent-mapae serve` binds to `127.0.0.1` and uses memory by default. The [encrypted local store](packages/cli/README.md#storage-and-recovery) requires a management key. Protect the store key separately from the database and backups. Restoring an older snapshot can undo revocations.
- `MAPAE_API_KEY` grants global administration. Each `MAPAE_ORG_API_KEYS` entry grants management access to one sponsor organization. Provider accounts and server configuration are shared across organizations.
- Real providers and non-loopback listeners require management authentication. The explicit `--allow-unauthenticated` or `MAPAE_ALLOW_UNAUTHENTICATED=true` override is for isolated in-memory tests. Use persistent storage, TLS termination and management authentication for network deployments.

## Reporting a Vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories on this repository rather than opening a public issue.
