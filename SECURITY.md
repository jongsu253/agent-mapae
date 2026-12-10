# Security Policy

## Supported Algorithms

- **Default**: `EdDSA` (`Ed25519`, 64-byte signatures, `OKP` JWK)
- **Post-Quantum (Opt-In)**: `ML-DSA-65` (FIPS 204, `AKP` JWK via Node.js 24+ `node:crypto`)

All tokens are verified offline against the Control Plane's JWKS document (`/.well-known/jwks.json`) with strict `alg` matching to prevent algorithm-confusion attacks.

## Secret & Keychain Handling

- Raw credentials, API keys, card PAN/CVC values, and 2FA TOTP seeds must **never** be stored in `MapaeRecord`, `CapabilityBinding.metadata`, signed token claims, or `AuditEvent` payloads.
- Long-lived secrets and 2FA seeds belong exclusively in an `AgentKeychain` (`SecretVault`), gated by `isMapaeUsable(record)`, and purged on `revoke`.

## Agent Daemon (`MAPAE_SOCK`) Threat Model

- `agent-mapae agent` (`@agent-mapae/agent-socket`) holds an agent's Mapae token, TOTP seeds, and Ed25519 private key, so the MCP server and Holder CLI need only `MAPAE_SOCK`. It returns one-time codes, domain-separated signatures, and the token (a bearer credential meant for presentation), never a TOTP seed or private key. Expired, revoked, or suspended Mapaes are refused, and the Control Plane check fails closed.
- The socket lives in a `0700` directory owned by the user and is `0600`. This keeps other OS users out. **Any process running as the same OS user can still connect and use the socket while the daemon runs**, exactly like `ssh-agent`. The daemon stops a compromised agent from copying raw secrets out; it does not stop that agent from requesting codes, signatures, or the token while it can reach the socket. For a stronger boundary, run the daemon as a different user or outside the agent's sandbox and expose the socket path only.
- Agent signatures cover `"agent-mapae/agent-signature/v1\0" || context || 0x00 || data`, so they cannot be confused with JWS signing inputs (such as Mapae tokens) or with signatures made for another `context`.
- Not covered: OS keychain storage, peer-credential checks, and Windows named pipes.

## HTTP Control Plane Deployment

- `agent-mapae serve` binds to `127.0.0.1` by default and keeps signing keys, Mapae records, and audit logs in process memory.
- Whenever any real (non-mock) provider is enabled or the server binds to a non-loopback host (such as `0.0.0.0`), `MAPAE_API_KEY` (`Authorization: Bearer <token>`) is required for all management and audit routes (only bypassable via explicit `--allow-unauthenticated` or `MAPAE_ALLOW_UNAUTHENTICATED=true` for local testing).
- Do not expose the built-in server directly to a public network without persistent storage, TLS termination, and an explicit `MAPAE_API_KEY`.

## Reporting a Vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories on this repository rather than opening a public issue.
