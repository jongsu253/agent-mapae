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
  /** Defaults to full Mapae revocation. Replacement cleanup targets only the supplied binding. */
  revoke(
    mapaeId: string,
    binding: CapabilityBinding,
    scope?: "binding" | "mapae",
  ): Promise<CapabilityBinding>;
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
    if (providerId !== undefined) {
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

export const DEFAULT_PROVIDER_TIMEOUT_MS = 10_000;

/** The deadline bounds the caller's wait. Adapters may still complete after it. */
export async function withProviderTimeout<T>(
  operation: Promise<T>,
  timeoutMs: number,
  onLateSuccess?: (value: T) => void | Promise<void>,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      reject(new Error(`Provider timed out after ${timeoutMs}ms`));
      if (onLateSuccess) {
        // The original call already failed. Detached cleanup records its own outcome.
        void operation.then(onLateSuccess).catch(() => {});
      }
    }, timeoutMs);
  });
  try {
    return await Promise.race([operation, deadline]);
  } finally {
    clearTimeout(timer);
  }
}

interface FanOutOptions {
  readonly timeoutMs?: number;
  /** Keep the lock until the adapter settles, even if our deadline expires first. */
  readonly pendingRevocations?: Set<string>;
  readonly onResult?: (result: FanOutItemResult, late: boolean) => void;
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
  options: FanOutOptions = {},
): Promise<{
  readonly capabilities: Readonly<Partial<Record<CapabilityKind, CapabilityBinding>>>;
  readonly results: readonly FanOutItemResult[];
}> {
  const updated = { ...record.capabilities };
  const bindings = Object.values(record.capabilities).filter(
    (binding) => binding !== undefined && (action !== "revoke" || binding.status !== "revoked"),
  );

  const settled = await Promise.allSettled(
    bindings.map(async (binding): Promise<FanOutItemResult> => {
      const { kind, providerId } = binding;
      const success = (next: CapabilityBinding): FanOutItemResult => {
        const expected = action === "revoke" ? "revoked" : "suspended";
        if (next.status !== expected) {
          throw new Error(next.error ?? `Provider returned ${next.status} on ${action}`);
        }
        const { error: _error, ...clean } = next;
        return { kind, providerId, ok: true, binding: { ...clean, kind, providerId } };
      };

      const failure = (err: unknown): FanOutItemResult => {
        const error = err instanceof Error ? err.message : String(err);
        return {
          kind,
          providerId,
          ok: false,
          error,
          binding: { ...binding, status: "failed", updatedAt: now.toISOString(), error },
        };
      };

      let result: FanOutItemResult;
      try {
        const provider = registry.get(kind, providerId);
        if (!provider) throw new Error(`No provider registered for ${kind}:${providerId}`);
        const locks = action === "revoke" ? options.pendingRevocations : undefined;
        const key = `${record.mapaeId}:${kind}`;
        if (locks?.has(key)) throw new Error("Provider revocation is still in progress");
        const operation =
          action === "suspend"
            ? provider.suspend(record.mapaeId, binding)
            : provider.revoke(record.mapaeId, binding);
        locks?.add(key);
        // Preserve a late failure too. A provider can confirm remote revocation but
        // still need local cleanup, which must survive until the next explicit retry.
        const outcome = operation
          .then(success)
          .catch(failure)
          .finally(() => locks?.delete(key));
        result = await withProviderTimeout(
          outcome,
          options.timeoutMs ?? DEFAULT_PROVIDER_TIMEOUT_MS,
          (late) => options.onResult?.(late, true),
        );
      } catch (err) {
        result = failure(err);
      }

      // Persistence errors must reach the caller, not turn into provider failures.
      options.onResult?.(result, false);
      return result;
    }),
  );

  const results: FanOutItemResult[] = [];
  for (const outcome of settled) {
    if (outcome.status === "rejected") throw outcome.reason;
    results.push(outcome.value);
    updated[outcome.value.kind] = outcome.value.binding;
  }
  return { capabilities: updated, results };
}
