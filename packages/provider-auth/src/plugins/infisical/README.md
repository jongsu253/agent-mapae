Part of [@agent-mapae/provider-auth](../../../README.md).

# Infisical Plugin

[Infisical](https://infisical.com) is an open-source secret management platform supporting [Machine Identities & Universal Auth](https://infisical.com/docs/documentation/platform/identities/universal-auth) and REST secret storage (`/api/v4/secrets`).

This plugin provides two integration points:

1. **`createInfisicalSecretVault`**: Backs `AgentKeychain` with Infisical Secrets API (`/api/v4/secrets`) using Universal Auth.
2. **`createInfisicalMachineIdentityConnector`**: Provisions a dedicated Machine Identity per agent (`POST /api/v1/identities`) with a Universal Auth client secret, and deletes it on Mapae revocation.

## Required Environment Variables

- `MAPAE_AUTH_PROVIDER=infisical`
- `INFISICAL_SITE_URL` *(optional, default `https://app.infisical.com`)*
- `INFISICAL_ADMIN_TOKEN` — Admin/org token for provisioning Machine Identities
- `INFISICAL_ORGANIZATION_ID` — Target Infisical organization ID
- `INFISICAL_ROLE_ID` *(optional)* — Role assigned to newly created agent Machine Identities
