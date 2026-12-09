# @agent-mapae/provider-email

Email capability adapters for **agent-mapae** ([root README](../../README.md)).

## Capability Principles

- **Domain portability**: Agent addresses derive from the sponsoring organization's domain (`<agent>@agents.<sponsor.domain>`) by default so switching email providers does not break the agent's external identity.
- **Zero-secret metadata**: Only non-secret routing identifiers (`address`, `inboxId`, `smtpHost`) are stored in `CapabilityBinding.metadata`.

## Supported Plugins

| Plugin      | Summary                                                 | Docs                                                   |
| ----------- | ------------------------------------------------------- | ------------------------------------------------------ |
| `resend`    | Resend Inboxes REST API adapter                         | [plugins/resend](./src/plugins/resend/README.md)       |
| `agentmail` | AgentMail AI-native inbox REST API adapter              | [plugins/agentmail](./src/plugins/agentmail/README.md) |
| `smtp-imap` | Vendor-neutral catch-all / plus-alias SMTP+IMAP adapter | [plugins/smtp-imap](./src/plugins/smtp-imap/README.md) |
