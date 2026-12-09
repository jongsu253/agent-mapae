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
  private readonly providers = new Map<CapabilityKind, CapabilityProvider>();

  register(provider: CapabilityProvider): this {
    if (this.providers.has(provider.kind)) {
      throw new Error(`Provider already registered for capability: ${provider.kind}`);
    }
    this.providers.set(provider.kind, provider);
    return this;
  }

  replace(provider: CapabilityProvider): this {
    this.providers.set(provider.kind, provider);
    return this;
  }

  get(kind: CapabilityKind): CapabilityProvider | undefined {
    return this.providers.get(kind);
  }

  has(kind: CapabilityKind): boolean {
    return this.providers.has(kind);
  }

  list(): readonly CapabilityProvider[] {
    return [...this.providers.values()];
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
        const provider = registry.get(kind);
        if (!provider) {
          const error = `No provider registered for ${kind}`;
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
