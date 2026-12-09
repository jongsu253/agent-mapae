# @agent-mapae/provider-phone

Telecom & phone-number provisioning adapters for **agent-mapae** ([root README](../../README.md)).

## Capability Principles

- **Scoped allocation**: Each agent receives a dedicated number reference without exposing carrier API credentials in `CapabilityBinding.metadata`.
- **Clean release**: Revoking a Mapae releases the number back to the carrier pool to stop billing and routing.

## Supported Plugins

| Plugin       | Summary                                                            | Docs                                                     |
| ------------ | ------------------------------------------------------------------ | -------------------------------------------------------- |
| `koreaaitel` | Korea AI Tel (`koreaaitel.com`) 070 / business number REST adapter | [plugins/koreaaitel](./src/plugins/koreaaitel/README.md) |
