Part of [@agent-mapae/provider-auth](../../../README.md).

# Google Service Account Plugin

Exchanges an RS256-signed JWT assertion for an OAuth 2.0 access token via [Google Service Accounts](https://developers.google.com/identity/protocols/oauth2/service-account) (`node:crypto`, zero external SDKs).

## Programmatic Options

- `clientEmail` — Service account email
- `privateKeyPem` — PKCS#8 private key PEM
- `scopes` — Requested Google API OAuth scopes
