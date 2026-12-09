# @agent-mapae/provider-auth

Authentication, **AgentKeychain (2FA TOTP + SecretVault)**, and external service account connectors for **agent-mapae** ([root README](../../README.md)).

## Capability Principles

- **Never expose raw secrets**: Long-lived tokens, API keys, and 2FA TOTP seeds remain inside `AgentKeychain` (`SecretVault`) and never appear in `MapaeRecord`, `CapabilityBinding.metadata`, or signed Mapae tokens.
- **Lifecycle-gated access**: `AgentKeychain` checks `isMapaeUsable(record)` before issuing TOTP codes or credentials, and purges all stored secrets when a Mapae is revoked.
- **Independent agent identities**: Prefer app/bot/machine identities over human user impersonation.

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
