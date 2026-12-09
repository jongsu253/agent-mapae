Part of [@agent-mapae/provider-verification](../../../README.md).

# DNS TXT Verification Plugin

Verifies organization domain ownership via standard DNS TXT records using Node.js built-in `node:dns/promises` (zero external dependencies or API keys).

## Environment Variables

- `MAPAE_VERIFICATION_PROVIDER=dns-txt`
- `DNS_TXT_PREFIX` _(optional, default `_agent-mapae`)_
- `DNS_TXT_KEY` _(optional, default `mapae-org`)_

## Expected DNS Record

Publish a TXT record at `_agent-mapae.<sponsor.domain>` with value:

```text
mapae-org=<organizationId>
```
