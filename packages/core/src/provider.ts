import type {
  AgentIdentity,
  CapabilityBinding,
  CapabilityBindingStatus,
  CapabilityKind,
  MapaeRecord,
} from "./types.js";

export interface ProvisionContext {
  readonly mapaeId: string;
  readonly identity: AgentIdentity;
  readonly config?: Readonly<Record<string, unknown>>;
}

export interface CapabilityProvider {
  readonly kind: CapabilityKind;
  readonly providerId: string;
  provision(context: ProvisionContext): Promise<CapabilityBinding>;
  suspend(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding>;
  revoke(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding>;
  getStatus(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBindingStatus>;
}

export class ProviderRegistry {
  private readonly byId = new Map<string, CapabilityProvider>();
  private readonly defaults = new Map<CapabilityKind, string>();

  private static key(kind: CapabilityKind, providerId: string): string {
    return `${kind}:${providerId}`;
  }

  register(provider: CapabilityProvider, options?: { readonly setDefault?: boolean }): this {
    const key = ProviderRegistry.key(provider.kind, provider.providerId);
    if (this.byId.has(key)) {
      throw new Error(`Provider already registered: ${key}`);
    }
    this.byId.set(key, provider);
    if (!this.defaults.has(provider.kind) || options?.setDefault === true) {
      this.defaults.set(provider.kind, provider.providerId);
    }
    return this;
  }

  /**
   * Registers or updates a provider and makes it the default for its capability kind,
   * while retaining any previously registered providers for zero-downtime coexistence.
   */
  replace(provider: CapabilityProvider): this {
    const key = ProviderRegistry.key(provider.kind, provider.providerId);
    this.byId.set(key, provider);
    this.defaults.set(provider.kind, provider.providerId);
    return this;
  }

  get(kind: CapabilityKind, providerId?: string): CapabilityProvider | undefined {
    if (providerId) {
      return this.byId.get(ProviderRegistry.key(kind, providerId));
    }
    const defaultId = this.defaults.get(kind);
    return defaultId ? this.byId.get(ProviderRegistry.key(kind, defaultId)) : undefined;
  }

  has(kind: CapabilityKind, providerId?: string): boolean {
    return this.get(kind, providerId) !== undefined;
  }

  list(kind?: CapabilityKind): readonly CapabilityProvider[] {
    const all = [...this.byId.values()];
    return kind ? all.filter((p) => p.kind === kind) : all;
  }
}

export interface FanOutItemResult {
  readonly kind: CapabilityKind;
  readonly providerId: string;
  readonly ok: boolean;
  readonly binding: CapabilityBinding;
  readonly error?: string;
}

/**
 * Propagates suspend or revoke across all bound capabilities without letting
 * a single provider failure block other providers or the control plane state.
 */
export async function fanOutCapabilityAction(
  action: "suspend" | "revoke",
  record: MapaeRecord,
  registry: ProviderRegistry,
  now: Date = new Date(),
): Promise<{
  readonly capabilities: Readonly<Partial<Record<CapabilityKind, CapabilityBinding>>>;
  readonly results: readonly FanOutItemResult[];
}> {
  const entries = Object.entries(record.capabilities) as Array<
    [CapabilityKind, CapabilityBinding | undefined]
  >;

  const updated: Partial<Record<CapabilityKind, CapabilityBinding>> = {
    ...record.capabilities,
  };

  const settled = await Promise.allSettled(
    entries
      .filter((entry): entry is [CapabilityKind, CapabilityBinding] => entry[1] !== undefined)
      .map(async ([kind, binding]): Promise<FanOutItemResult> => {
        const provider = registry.get(kind, binding.providerId);
        if (!provider) {
          const error = `No provider registered for ${kind}:${binding.providerId}`;
          return {
            kind,
            providerId: binding.providerId,
            ok: false,
            error,
            binding: {
              ...binding,
              status: "failed",
              updatedAt: now.toISOString(),
              error,
            },
          };
        }

        try {
          const nextBinding =
            action === "suspend"
              ? await provider.suspend(record.mapaeId, binding)
              : await provider.revoke(record.mapaeId, binding);
          return {
            kind,
            providerId: provider.providerId,
            ok: true,
            binding: nextBinding,
          };
        } catch (err) {
          const message = err instanceof Error ? err.message : String(err);
          return {
            kind,
            providerId: provider.providerId,
            ok: false,
            error: message,
            binding: {
              ...binding,
              status: "failed",
              updatedAt: now.toISOString(),
              error: message,
            },
          };
        }
      }),
  );

  const results: FanOutItemResult[] = [];
  for (const outcome of settled) {
    if (outcome.status === "fulfilled") {
      results.push(outcome.value);
      updated[outcome.value.kind] = outcome.value.binding;
    }
  }

  return { capabilities: updated, results };
}
