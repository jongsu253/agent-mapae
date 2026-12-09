Part of [@agent-mapae/provider-email](../../../README.md).

# Resend Email Plugin

[Resend](https://resend.com) provides developer-friendly transactional and inbound email APIs with managed inboxes ([Inboxes API Docs](https://resend.com/docs/api-reference/inboxes/create-inbox)).

## Required Environment Variables

- `MAPAE_EMAIL_PROVIDER=resend`
- `RESEND_API_KEY` — Resend API key
- `RESEND_DOMAIN` _(optional)_ — Overrides `agents.<sponsor.domain>`

## Vendor Behavior

- Sends `User-Agent: agent-mapae/0.0.1` on direct HTTP requests.
- `suspend()` uses a control-plane gate (`suspendStrategy: "control-plane-gate"`) because Resend's Inboxes API does not expose a native pause endpoint.
- `revoke()` deletes the inbox via `DELETE /inboxes/{id}` and treats `404` as idempotent success.
