Part of [@agent-mapae/provider-email](../../../README.md).

# AgentMail Plugin

[AgentMail](https://www.agentmail.to) is an email infrastructure platform built specifically for autonomous AI agents ([API Reference](https://docs.agentmail.to)).

## Required Environment Variables

- `MAPAE_EMAIL_PROVIDER=agentmail`
- `AGENTMAIL_API_KEY` — AgentMail API key
- `AGENTMAIL_DOMAIN` _(optional)_ — Custom domain; defaults to `agents.<sponsor.domain>` when present

## Vendor Behavior

- Uses `client_id: mapaeId` on `POST /v0/inboxes` for idempotent retries.
- `suspend()` sets `status: "deactivated"` via `PATCH /v0/inboxes/{inbox_id}`.
- `revoke()` handles asynchronous `202 Accepted` deletion and `409 resource_deleting` status checks cleanly.
