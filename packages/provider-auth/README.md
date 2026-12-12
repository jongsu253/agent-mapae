# @agent-mapae/provider-auth

Authentication, **AgentKeychain (2FA TOTP + SecretVault)**, and external service account connectors for **agent-mapae** ([root README](../../README.md)).

## Capability Principles

- **Never expose raw secrets**: Long-lived tokens, API keys, and 2FA TOTP seeds remain inside `AgentKeychain` (`SecretVault`) and never appear in `MapaeRecord`, `CapabilityBinding.metadata`, or signed Mapae tokens.
- **Lifecycle-gated access**: `AgentKeychain` checks `isMapaeUsable(record)` before issuing TOTP codes or credentials, and purges all stored secrets when a Mapae is revoked.
- **Independent agent identities**: Prefer app/bot/machine identities over human user impersonation.

## Revocation

Connection replacement removes only the superseded credential. Full revocation attempts to purge all local credentials and TOTP seeds even if a remote operation fails. For connectors using per-agent tokens, `createServiceAuthProvider` retries transient revocation errors before purge. Set `maxRevocationAttempts` from 1 to 3 (default 2). Shared tokens are excluded from automatic retries. If a required token is already gone and the provider has not confirmed revocation, the binding remains failed and requires manual verification.

## Supported Plugins

| Plugin      | Summary                                                        | Docs                                                   |
| ----------- | -------------------------------------------------------------- | ------------------------------------------------------ |
| `infisical` | Infisical SecretVault + per-agent Machine Identity connector   | [plugins/infisical](./src/plugins/infisical/README.md) |
| `vault`     | HashiCorp Vault AppRole token connector                        | [plugins/vault](./src/plugins/vault/README.md)         |
| `github`    | GitHub App installation access token connector                 | [plugins/github](./src/plugins/github/README.md)       |
| `slack`     | Slack Bot (`auth.test` / `auth.revoke`) connector              | [plugins/slack](./src/plugins/slack/README.md)         |
| `linear`    | Linear `actor=app` OAuth connector                             | [plugins/linear](./src/plugins/linear/README.md)       |
| `notion`    | Notion Integration bot connector                               | [plugins/notion](./src/plugins/notion/README.md)       |
| `google`    | Google Service Account RS256 JWT connector (programmatic only) | [plugins/google](./src/plugins/google/README.md)       |
