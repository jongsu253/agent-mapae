# @agent-mapae/providers-mock

Zero-config in-memory capability providers for **agent-mapae** ([root README](../../README.md)).

## Responsibilities

- Provides deterministic in-memory adapters for all 5 capabilities (`email`, `phone`, `auth`, `wallet`, `verification`) via `createMockProviderRegistry()`.
- Supports per-provider failure injection (`failOn: ["provision" | "suspend" | "revoke"]`) for testing partial failures and kill-switch resilience without external API keys.
