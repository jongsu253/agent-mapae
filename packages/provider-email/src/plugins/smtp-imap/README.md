Part of [@agent-mapae/provider-email](../../../README.md).

# SMTP + IMAP Plugin

Standard protocol adapter for self-hosted mail servers or existing corporate SMTP/IMAP infrastructure (zero external vendor lock-in).

## Required Environment Variables

- `MAPAE_EMAIL_PROVIDER=smtp-imap`
- `SMTP_HOST`, `SMTP_PORT` *(default `587`)*, `SMTP_USER` *(optional)*
- `IMAP_HOST`, `IMAP_PORT` *(default `993`)*, `IMAP_USER` *(optional)*
- `SMTP_DOMAIN` *(optional)* — Defaults to `agents.<sponsor.domain>`
- `SMTP_ADDRESSING_MODE` *(optional)* — `catch-all` (default) or `plus-alias`

## Adapter Behavior

- Standard SMTP/IMAP has no mailbox creation API; this adapter manages logical `catch-all` or `plus-alias` routes via `AliasStore` (`InMemoryAliasStore` by default).
- Credentials are never written to `CapabilityBinding.metadata`.
