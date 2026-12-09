Part of [@agent-mapae/provider-auth](../../../README.md).

# Slack Bot Plugin

Connects an agent as an independent [Slack Bot](https://api.slack.com/authentication/basics) (`auth.test` verification and `auth.revoke` on kill-switch).

## Required Environment Variables

- `MAPAE_AUTH_PROVIDER=slack`
- `SLACK_BOT_TOKEN` — Bot User OAuth Token (`xoxb-...`)

## Vendor Behavior

- Because Slack Bot User OAuth tokens are shared across a workspace, `revoke()` purges the agent's `AgentKeychain` entry by default without calling `auth.revoke` remotely (pass `revokeSharedToken: true` programmatically to revoke the shared token itself).
