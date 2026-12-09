Part of [@agent-mapae/provider-email](../../../README.md).

# SMTP + IMAP Plugin

Standard protocol adapter for self-hosted mail servers or existing corporate SMTP/IMAP infrastructure (zero external vendor lock-in).

## Required Environment Variables

- `MAPAE_EMAIL_PROVIDER=smtp-imap`
- `SMTP_HOST`, `SMTP_PORT` _(default `587`)_, `SMTP_USER` _(optional)_
- `IMAP_HOST`, `IMAP_PORT` _(default `993`)_, `IMAP_USER` _(optional)_
- `SMTP_DOMAIN` _(optional)_ — Defaults to `agents.<sponsor.domain>`
- `SMTP_ADDRESSING_MODE` _(optional)_ — `catch-all` (default) or `plus-alias`

## Adapter Behavior

- Standard SMTP/IMAP has no mailbox creation API; this adapter manages logical `catch-all` or `plus-alias` routes via `AliasStore` (`InMemoryAliasStore` by default).
- Credentials are never written to `CapabilityBinding.metadata`.
