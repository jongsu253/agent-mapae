Part of [@agent-mapae/provider-auth](../../../README.md).

# Notion Integration Plugin

Verifies and binds a [Notion Integration](https://developers.notion.com/docs/authorization) bot identity (`GET /v1/users/me`).

## Required Environment Variables

- `MAPAE_AUTH_PROVIDER=notion`
- `NOTION_TOKEN` — Notion internal integration secret

## Vendor Behavior

- Notion internal integrations have no remote token revocation endpoint; `revoke()` purges the stored secret from `AgentKeychain`.
