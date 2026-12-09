# @agent-mapae/provider-verification

Organization verification adapters for **agent-mapae** ([root README](../../README.md)).

## Capability Principles

- **Zero-trust sponsor binding**: Confirms that an agent's declared sponsoring organization actually controls its claimed domain before issuing active verification.
- **Live re-validation**: `getStatus()` can re-query authoritative DNS state without storing mutable flags.

## Supported Plugins

| Plugin    | Summary                                             | Docs                                               |
| --------- | --------------------------------------------------- | -------------------------------------------------- |
| `dns-txt` | Node.js `node:dns/promises` TXT record verification | [plugins/dns-txt](./src/plugins/dns-txt/README.md) |
