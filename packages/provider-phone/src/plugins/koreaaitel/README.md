Part of [@agent-mapae/provider-phone](../../../README.md).

# Korea AI Tel Plugin

[Korea AI Tel](https://koreaaitel.com) provides REST APIs for provisioning Korean `070` and business phone numbers with AI voice/SMS webhook and SIP routing.

## Required Environment Variables

- `MAPAE_PHONE_PROVIDER=koreaaitel`
- `KOREAAITEL_API_KEY` — API Bearer token
- `KOREAAITEL_ACCOUNT_ID` — Account ID
- `KOREAAITEL_WEBHOOK_URL` *(optional)* — Voice/SMS webhook URL attached on provision

## Vendor Behavior

- Auto-picks from `GET /v1/accounts/{accountId}/numbers/available` when `config.number` is omitted.
- `suspend()` detaches routing (`PUT .../numbers/{number}` with `{ webhook_url: null, active: false }`).
- `revoke()` releases the number via `DELETE .../numbers/{number}` and treats `404` as idempotent success.
