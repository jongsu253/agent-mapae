# Contributing to agent-mapae

Thank you for your interest in **agent-mapae**.

## Authoring a New Capability Provider

Every capability adapter implements the thin `CapabilityProvider` contract from `@agent-mapae/core`:

```ts
import type {
  CapabilityBinding,
  CapabilityBindingStatus,
  CapabilityProvider,
  ProvisionContext,
} from "@agent-mapae/core";

export function createCustomProvider(): CapabilityProvider {
  return {
    kind: "email", // "email" | "phone" | "auth" | "wallet" | "verification"
    providerId: "custom-example",

    async provision(context: ProvisionContext): Promise<CapabilityBinding> {
      // Allocate the resource and return its binding (never put secrets in metadata)
      throw new Error("Not implemented");
    },

    async suspend(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      return { ...binding, status: "suspended", updatedAt: new Date().toISOString() };
    },

    async revoke(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      // Must be idempotent when the remote resource is already deleted (e.g. HTTP 404)
      return { ...binding, status: "revoked", updatedAt: new Date().toISOString() };
    },

    async getStatus(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBindingStatus> {
      return binding.status;
    },
  };
}
```

### Provider Guidelines

1. **Zero secrets in metadata**: Never return API keys, passwords, PAN/CVC, or TOTP seeds in `CapabilityBinding.metadata`. Use `AgentKeychain` for secrets.
2. **Idempotent `revoke`**: Treat already-deleted remote resources (`404`) as successful revocation so kill-switch fan-out converges cleanly.
3. **Minimal dependencies**: Prefer Node.js 24+ built-ins (`fetch`, `node:crypto`, `node:dns/promises`) and inject `fetch` or DNS resolvers for deterministic unit tests.

## Plugin Layout & 3-Tier Documentation

Place new vendor/service adapters under `packages/provider-<kind>/src/plugins/<vendor>/{index.ts,README.md}`:

- **Root `README.md`**: Project overview, role-first package map, and quickstart commands.
- **Capability `packages/provider-<kind>/README.md`**: Capability principles, security invariants, and a table linking to its plugins.
- **Plugin `src/plugins/<vendor>/README.md`**: Vendor overview, official docs links, required env vars, and vendor-specific constraints (no duplication of parent docs).

## Pull Request Checklist

```bash
pnpm install
pnpm fmt
pnpm check
```

Ensure `pnpm check` (`oxfmt --check`, `oxlint --deny-warnings`, `tsc --noEmit` typecheck, `tsc` build, and Vitest) passes with zero warnings or failures before opening a pull request. Use `pnpm test:watch` during development and `pnpm test:coverage` to inspect V8 coverage.
