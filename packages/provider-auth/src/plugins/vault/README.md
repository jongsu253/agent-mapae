Part of [@agent-mapae/provider-auth](../../../README.md).

# HashiCorp Vault Plugin

Authenticates an agent via [HashiCorp Vault AppRole](https://developer.hashicorp.com/vault/docs/auth/approle) and revokes its leased client token on kill-switch (`POST /v1/auth/token/revoke-self`).

## Required Environment Variables

- `MAPAE_AUTH_PROVIDER=vault`
- `VAULT_ADDR` — Vault server base URL
- `VAULT_ROLE_ID` — AppRole Role ID
- `VAULT_SECRET_ID` — AppRole Secret ID
