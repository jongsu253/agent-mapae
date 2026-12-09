Part of [@agent-mapae/provider-auth](../../../README.md).

# Linear App (`actor=app`) Plugin

Obtains first-class agent OAuth tokens using [Linear's `actor=app`](https://linear.app/developers/oauth-actor-authorization) client credentials flow so issues and comments appear under the agent's own identity.

## Required Environment Variables

- `MAPAE_AUTH_PROVIDER=linear`
- `LINEAR_CLIENT_ID`
- `LINEAR_CLIENT_SECRET`
