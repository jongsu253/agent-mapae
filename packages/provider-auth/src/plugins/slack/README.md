Part of [@agent-mapae/provider-auth](../../../README.md).

# Slack Bot Plugin

Connects an agent as an independent [Slack Bot](https://api.slack.com/authentication/basics) (`auth.test` verification and `auth.revoke` on kill-switch).

## Required Environment Variables

- `MAPAE_AUTH_PROVIDER=slack`
- `SLACK_BOT_TOKEN` — Bot User OAuth Token (`xoxb-...`)
