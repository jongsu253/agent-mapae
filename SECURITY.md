# Security Policy

## Supported Algorithms

- **Default**: `EdDSA` (`Ed25519`, 64-byte signatures, `OKP` JWK)
- **Post-Quantum (Opt-In)**: `ML-DSA-65` (FIPS 204, `AKP` JWK via Node.js 24+ `node:crypto`)

All tokens are verified offline against the Control Plane's JWKS document (`/.well-known/jwks.json`) with strict `alg` matching to prevent algorithm-confusion attacks.

## Secret & Keychain Handling

- Raw credentials, API keys, card PAN/CVC values, and 2FA TOTP seeds must **never** be stored in `MapaeRecord`, `CapabilityBinding.metadata`, signed token claims, or `AuditEvent` payloads.
- Long-lived secrets and 2FA seeds belong exclusively in an `AgentKeychain` (`SecretVault`), gated by `isMapaeUsable(record)`, and purged on `revoke`.

## HTTP Control Plane Deployment

- `agent-mapae serve` binds to `127.0.0.1` by default and keeps signing keys, Mapae records, and audit logs in process memory.
- Whenever any real (non-mock) provider is enabled or the server binds to a non-loopback host (such as `0.0.0.0`), `MAPAE_API_KEY` (`Authorization: Bearer <token>`) is required for all management and audit routes (only bypassable via explicit `--allow-unauthenticated` or `MAPAE_ALLOW_UNAUTHENTICATED=true` for local testing).
- Do not expose the built-in server directly to a public network without persistent storage, TLS termination, and an explicit `MAPAE_API_KEY`.

## Reporting a Vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories on this repository rather than opening a public issue.
