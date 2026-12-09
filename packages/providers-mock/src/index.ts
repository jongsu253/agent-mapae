import {
  ProviderRegistry,
  type CapabilityBinding,
  type CapabilityBindingStatus,
  type CapabilityKind,
  type CapabilityProvider,
  type ProvisionContext,
} from "@agent-mapae/core";

export type MockAction = "provision" | "suspend" | "revoke";

export interface MockProviderOptions {
  readonly providerId?: string;
  readonly failOn?: readonly MockAction[];
}

function slugify(name: string): string {
  const cleaned = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return cleaned || "agent";
}

function createBaseMockProvider(
  kind: CapabilityKind,
  defaultProviderId: string,
  buildBinding: (
    ctx: ProvisionContext,
    providerId: string,
    nowIso: string,
  ) => Omit<CapabilityBinding, "kind" | "providerId" | "status" | "updatedAt">,
  options: MockProviderOptions = {},
): CapabilityProvider {
  const providerId = options.providerId ?? defaultProviderId;
  const failSet = new Set<MockAction>(options.failOn ?? []);
  const statuses = new Map<string, CapabilityBindingStatus>();

  return {
    kind,
    providerId,
    async provision(context: ProvisionContext): Promise<CapabilityBinding> {
      if (failSet.has("provision")) {
        throw new Error(`[${providerId}] simulated provision failure`);
      }
      const nowIso = new Date().toISOString();
      const extra = buildBinding(context, providerId, nowIso);
      const key = `${context.mapaeId}:${extra.externalRef ?? kind}`;
      statuses.set(key, "active");
      return {
        kind,
        providerId,
        status: "active",
        updatedAt: nowIso,
        ...extra,
      };
    },
    async suspend(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      if (failSet.has("suspend")) {
        throw new Error(`[${providerId}] simulated suspend failure`);
      }
      const key = `${mapaeId}:${binding.externalRef ?? kind}`;
      statuses.set(key, "suspended");
      return {
        ...binding,
        status: "suspended",
        updatedAt: new Date().toISOString(),
      };
    },
    async revoke(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      if (failSet.has("revoke")) {
        throw new Error(`[${providerId}] simulated revoke failure`);
      }
      const key = `${mapaeId}:${binding.externalRef ?? kind}`;
      statuses.set(key, "revoked");
      return {
        ...binding,
        status: "revoked",
        updatedAt: new Date().toISOString(),
      };
    },
    async getStatus(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBindingStatus> {
      const key = `${mapaeId}:${binding.externalRef ?? kind}`;
      return statuses.get(key) ?? binding.status;
    },
  };
}

export function createMockEmailProvider(options?: MockProviderOptions): CapabilityProvider {
  return createBaseMockProvider(
    "email",
    "mock-email",
    (ctx) => {
      const domain = ctx.identity.sponsor.domain ?? "local.test";
      const address = `${slugify(ctx.identity.name)}@agents.${domain}`;
      return {
        externalRef: address,
        metadata: { address, portableDomain: domain },
      };
    },
    options,
  );
}

export function createMockPhoneProvider(options?: MockProviderOptions): CapabilityProvider {
  let seq = 1000;
  return createBaseMockProvider(
    "phone",
    "mock-phone",
    () => {
      seq += 1;
      const phoneNumber = `+1555000${seq}`;
      return {
        externalRef: phoneNumber,
        metadata: { phoneNumber },
      };
    },
    options,
  );
}

export function createMockAuthProvider(options?: MockProviderOptions): CapabilityProvider {
  return createBaseMockProvider(
    "auth",
    "mock-auth",
    (ctx) => ({
      externalRef: `vault:${ctx.identity.agentId}`,
      metadata: { vaultNamespace: `agents/${ctx.identity.agentId}` },
    }),
    options,
  );
}

export function createMockWalletProvider(options?: MockProviderOptions): CapabilityProvider {
  return createBaseMockProvider(
    "wallet",
    "mock-wallet",
    (ctx) => {
      const budgetUsd =
        typeof ctx.config?.budgetUsd === "number" ? ctx.config.budgetUsd : 100;
      return {
        externalRef: `wallet:${ctx.identity.agentId}`,
        metadata: { budgetUsd, currency: "USD" },
      };
    },
    options,
  );
}

export function createMockVerificationProvider(options?: MockProviderOptions): CapabilityProvider {
  return createBaseMockProvider(
    "verification",
    "mock-verification",
    (ctx) => ({
      externalRef: `org:${ctx.identity.sponsor.organizationId}`,
      metadata: {
        domain: ctx.identity.sponsor.domain ?? "unverified.local",
        sponsorId: ctx.identity.sponsor.sponsorId,
      },
    }),
    options,
  );
}

export type MockRegistryOptions = Readonly<Partial<Record<CapabilityKind, MockProviderOptions>>>;

export function createMockProviderRegistry(options: MockRegistryOptions = {}): ProviderRegistry {
  return new ProviderRegistry()
    .register(createMockEmailProvider(options.email))
    .register(createMockPhoneProvider(options.phone))
    .register(createMockAuthProvider(options.auth))
    .register(createMockWalletProvider(options.wallet))
    .register(createMockVerificationProvider(options.verification));
}
