Part of [@agent-mapae/provider-auth](../../../README.md).

# GitHub App Plugin

Issues scoped installation access tokens for an agent using a [GitHub App](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation) without binding to a human user account.

## Required Environment Variables

- `MAPAE_AUTH_PROVIDER=github`
- `GITHUB_APP_JWT` — Signed GitHub App JWT
- `GITHUB_INSTALLATION_ID` — Target GitHub App installation ID
