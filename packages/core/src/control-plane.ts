import { randomUUID } from "node:crypto";
import {
  agentPublicKeyToJwk,
  exportJwks,
  generateSigningKeyPair,
  signMapaeToken,
  verifyMapaeToken,
  type JwksDocument,
  type MapaeTokenClaims,
  type SigningAlgorithm,
  type SigningKeyPair,
  type VerifyMapaeResult,
} from "./crypto.js";
import { assertTransition, InvalidTransitionError } from "./lifecycle.js";
import type { ControlPlaneStore } from "./persistence.js";
import {
  DEFAULT_PROVIDER_TIMEOUT_MS,
  withProviderTimeout,
  fanOutCapabilityAction,
  ProviderRegistry,
  type CapabilityProvider,
  type FanOutItemResult,
} from "./provider.js";
import type {
  AgentIdentity,
  AuditEvent,
  CapabilityBinding,
  CapabilityKind,
  MapaeRecord,
  Sponsor,
} from "./types.js";

export interface MapaeControlPlaneOptions {
  readonly issuer: string;
  readonly providers?: ProviderRegistry;
  readonly store?: ControlPlaneStore;
  readonly providerTimeoutMs?: number;
  readonly defaultTtlSeconds?: number;
  readonly signingAlgorithm?: SigningAlgorithm;
  readonly clock?: () => Date;
}

export interface IssueMapaeRequest {
  readonly agentId?: string;
  readonly name: string;
  /** Agent-held Ed25519 public key (`ed25519:<x>`); bound into tokens as `cnf`. Omit for a Mapae without key binding. */
  readonly publicKey?: string;
  readonly sponsor: Sponsor;
  readonly actorId: string;
  readonly capabilities?: readonly CapabilityKind[];
  readonly capabilityConfigs?: Readonly<
    Partial<Record<CapabilityKind, Readonly<Record<string, unknown>>>>
  >;
  readonly ttlSeconds?: number;
}

export interface IssueMapaeResult {
  readonly record: MapaeRecord;
  readonly token: string;
  readonly partialFailures: readonly { readonly kind: CapabilityKind; readonly error: string }[];
}

export interface ReissueMapaeOptions {
  readonly actorId: string;
  readonly replaceCapabilities?: readonly CapabilityKind[];
  readonly capabilityConfigs?: Readonly<
    Partial<Record<CapabilityKind, Readonly<Record<string, unknown>>>>
  >;
  readonly ttlSeconds?: number;
}

export interface LifecycleActionOptions {
  readonly actorId: string;
  readonly reason?: string;
}

export interface VerifyOptions {
  readonly expectedIssuer?: string;
  readonly checkRevocation?: boolean;
}

function sameResource(previous: CapabilityBinding | undefined, next: CapabilityBinding): boolean {
  return previous?.providerId === next.providerId && previous.externalRef === next.externalRef;
}

type NewAuditEvent = Omit<AuditEvent, "eventId">;

export class MapaeControlPlane {
  private readonly issuer: string;
  private readonly registry: ProviderRegistry;
  private readonly defaultTtlSeconds: number;
  private readonly store?: ControlPlaneStore;
  private readonly providerTimeoutMs: number;
  private storageFailed = false;
  private readonly revoking = new Set<string>();
  private readonly pendingRevocations = new Set<string>();
  private readonly clock: () => Date;

  private keys: readonly SigningKeyPair[];
  private readonly records = new Map<string, MapaeRecord>();
  private readonly suspending = new WeakSet<MapaeRecord>();
  private readonly auditLog: AuditEvent[] = [];

  constructor(options: MapaeControlPlaneOptions) {
    this.issuer = options.issuer;
    this.registry = options.providers ?? new ProviderRegistry();
    this.defaultTtlSeconds = options.defaultTtlSeconds ?? 86400;
    this.clock = options.clock ?? (() => new Date());
    this.providerTimeoutMs = options.providerTimeoutMs ?? DEFAULT_PROVIDER_TIMEOUT_MS;
    if (
      !Number.isInteger(this.providerTimeoutMs) ||
      this.providerTimeoutMs < 1 ||
      this.providerTimeoutMs > 2_147_483_647
    ) {
      throw new RangeError("providerTimeoutMs must be a positive 32-bit integer");
    }
    this.store = options.store;
    const state = this.store?.load();
    if (!state) {
      this.keys = [generateSigningKeyPair(undefined, this.clock(), options.signingAlgorithm)];
      this.commit();
      return;
    }
    if (state.issuer !== this.issuer) throw new Error("Control plane issuer mismatch");
    this.keys = state.keys;
    this.getActiveSigningKey();
    this.auditLog = [...state.auditLog];
    const recovery: NewAuditEvent[] = [];
    for (const record of state.records) {
      if (record.status !== "rotating") {
        this.records.set(record.mapaeId, record);
        continue;
      }
      const timestamp = this.clock().toISOString();
      this.records.set(record.mapaeId, { ...record, status: "suspended", updatedAt: timestamp });
      recovery.push({
        mapaeId: record.mapaeId,
        agentId: record.identity.agentId,
        action: "mapae.suspended",
        actorId: "control-plane",
        timestamp,
        detail: { reason: "Interrupted rotation" },
      });
    }
    if (recovery.length) this.commit(undefined, recovery);
  }

  get available(): boolean {
    return !this.storageFailed;
  }

  get signingAlgorithm(): SigningAlgorithm {
    return this.getActiveSigningKey().alg;
  }

  private ensureAvailable(): void {
    if (this.storageFailed) throw new Error("Control plane storage failed; reload required");
  }

  /** Publish state and audit together, only after the synchronous store accepts the snapshot. */
  private commit(
    record?: MapaeRecord,
    events: readonly NewAuditEvent[] = [],
    keys = this.keys,
  ): void {
    this.ensureAvailable();
    const additions = events.map((event) => ({
      eventId: `evt_${randomUUID().slice(0, 12)}`,
      ...event,
    }));
    if (this.store) {
      const records = new Map(this.records);
      if (record) records.set(record.mapaeId, record);
      try {
        this.store.save({
          issuer: this.issuer,
          keys,
          records: [...records.values()],
          auditLog: [...this.auditLog, ...additions],
        });
      } catch (error) {
        this.storageFailed = true;
        throw error;
      }
    }
    this.keys = keys;
    if (record) this.records.set(record.mapaeId, record);
    for (const event of additions) this.auditLog.push(event);
  }

  private getActiveSigningKey(): SigningKeyPair {
    const active = this.keys.toReversed().find((k) => !k.retiredAt);
    if (!active) {
      throw new Error("No active signing key available");
    }
    return active;
  }

  getJwks(): JwksDocument {
    return exportJwks(this.keys);
  }

  rotateSigningKey(actorId: string, algorithm?: SigningAlgorithm): SigningKeyPair {
    const now = this.clock();
    const current = this.getActiveSigningKey();
    this.ensureAvailable();
    const nextAlg = algorithm ?? current.alg;
    const nextKey = generateSigningKeyPair(undefined, now, nextAlg);
    const keys = this.keys.map((key) =>
      key === current ? { ...key, retiredAt: now.toISOString() } : key,
    );
    this.commit(
      undefined,
      [
        {
          mapaeId: "control-plane",
          agentId: "control-plane",
          action: "key.rotated",
          actorId,
          timestamp: now.toISOString(),
          detail: { previousKid: current.kid, newKid: nextKey.kid, alg: nextAlg },
        },
      ],
      [...keys, nextKey],
    );

    return nextKey;
  }

  async issue(request: IssueMapaeRequest): Promise<IssueMapaeResult> {
    const now = this.clock();
    const nowIso = now.toISOString();
    this.ensureAvailable();
    const mapaeId = `mapae_${randomUUID().slice(0, 12)}`;
    const agentId = request.agentId ?? `agt_${randomUUID().slice(0, 12)}`;

    if (request.publicKey !== undefined) {
      agentPublicKeyToJwk(request.publicKey);
    }

    const identity: AgentIdentity = {
      agentId,
      name: request.name,
      ...(request.publicKey === undefined ? {} : { publicKey: request.publicKey }),
      sponsor: request.sponsor,
      createdAt: nowIso,
    };

    const ttl = request.ttlSeconds ?? this.defaultTtlSeconds;
    const expiresAt = new Date(now.getTime() + ttl * 1000).toISOString();
    const requestedKinds = [...new Set(request.capabilities)];
    const { bindings, partialFailures, events, discard } = await this.provisionCapabilities(
      mapaeId,
      identity,
      requestedKinds,
      request.capabilityConfigs,
      request.actorId,
      now,
    );

    assertTransition("requested", "provisioning");
    assertTransition("provisioning", "active");

    const record: MapaeRecord = {
      mapaeId,
      version: 1,
      identity,
      status: "active",
      capabilities: bindings,
      issuedAt: nowIso,
      updatedAt: nowIso,
      expiresAt,
    };

    try {
      const token = this.signRecord(record, now);
      this.commit(record, [
        ...events,
        {
          mapaeId,
          agentId,
          action: "mapae.issued",
          actorId: request.actorId,
          timestamp: nowIso,
          detail: {
            version: 1,
            capabilities: requestedKinds,
            partialFailures: partialFailures.length,
          },
        },
      ]);
      return { record, token, partialFailures };
    } catch (error) {
      await discard();
      throw error;
    }
  }

  async reissue(
    mapaeId: string,
    options: ReissueMapaeOptions,
  ): Promise<{ readonly record: MapaeRecord; readonly token: string }> {
    const existing = this.requireRecord(mapaeId);
    assertTransition(existing.status, "rotating");

    const now = this.clock();
    const nowIso = now.toISOString();
    const replaceKinds = [...new Set(options.replaceCapabilities)];
    const ttl = options.ttlSeconds ?? this.defaultTtlSeconds;
    const expiresAt = new Date(now.getTime() + ttl * 1000).toISOString();
    const nextCapabilities = { ...existing.capabilities };
    let events: NewAuditEvent[] = [];

    let discard: (() => Promise<void>) | undefined;
    try {
      if (replaceKinds.length > 0) {
        // Only one rotation can own the next version. Suspend and revoke can still preempt it.
        const rotating: MapaeRecord = { ...existing, status: "rotating", updatedAt: nowIso };
        this.commit(rotating);
        const provisioned = await this.provisionCapabilities(
          mapaeId,
          existing.identity,
          replaceKinds,
          options.capabilityConfigs,
          options.actorId,
          now,
        );

        const { bindings } = provisioned;
        events = provisioned.events;
        discard = provisioned.discard;
        const latest = this.requireRecord(mapaeId);
        if (latest !== rotating) {
          const abandoned = Object.values(bindings).filter(
            (binding) =>
              binding.status !== "failed" &&
              (latest.status === "revoked" ||
                !sameResource(latest.capabilities[binding.kind], binding)),
          );
          this.commit(undefined, events);
          discard = undefined;
          await this.cleanupBindings(mapaeId, existing.identity, abandoned, options.actorId, false);
          throw new InvalidTransitionError(latest.status, "active");
        }

        const replaced: CapabilityBinding[] = [];
        for (const kind of replaceKinds) {
          const next = bindings[kind];
          const previous = existing.capabilities[kind];
          if (!next || (next.status === "failed" && previous)) continue;
          nextCapabilities[kind] = next;
          if (previous && previous.status !== "revoked" && !sameResource(previous, next)) {
            replaced.push(previous);
          }
        }

        if (replaced.length > 0) {
          // A kill switch during cleanup must reach the new resources immediately.
          const swapped = { ...rotating, capabilities: nextCapabilities };
          this.commit(swapped, events);
          discard = undefined;
          events = [];
          await this.cleanupBindings(mapaeId, existing.identity, replaced, options.actorId, true);
          const current = this.requireRecord(mapaeId);
          if (current !== swapped) {
            throw new InvalidTransitionError(current.status, "active");
          }
        }
      }

      assertTransition("rotating", "active");
      const updated: MapaeRecord = {
        ...existing,
        version: existing.version + 1,
        status: "active",
        capabilities: nextCapabilities,
        updatedAt: nowIso,
        expiresAt,
      };

      const token = this.signRecord(updated, now);
      this.commit(updated, [
        ...events,
        {
          mapaeId,
          agentId: updated.identity.agentId,
          action: "mapae.reissued",
          actorId: options.actorId,
          timestamp: nowIso,
          detail: { version: updated.version, replaceCapabilities: replaceKinds },
        },
      ]);
      return { record: updated, token };
    } catch (error) {
      if (discard) await discard();
      throw error;
    }
  }

  async suspend(
    mapaeId: string,
    options: LifecycleActionOptions,
  ): Promise<{ readonly record: MapaeRecord; readonly fanOut: readonly FanOutItemResult[] }> {
    const existing = this.requireRecord(mapaeId);
    assertTransition(existing.status, "suspended");

    const now = this.clock();
    const nowIso = now.toISOString();
    const suspending: MapaeRecord = { ...existing, status: "suspended", updatedAt: nowIso };
    this.suspending.add(suspending);
    this.commit(suspending);
    const { capabilities, results } = await fanOutCapabilityAction(
      "suspend",
      existing,
      this.registry,
      now,
      { timeoutMs: this.providerTimeoutMs },
    );

    const events: NewAuditEvent[] = [];
    for (const item of results) {
      events.push({
        mapaeId,
        agentId: existing.identity.agentId,
        action: item.ok ? "capability.suspended" : "capability.failed",
        actorId: options.actorId,
        timestamp: nowIso,
        detail: { kind: item.kind, providerId: item.providerId, error: item.error },
      });
    }

    const current = this.requireRecord(mapaeId);
    if (current !== suspending) {
      this.commit(undefined, events);
      throw new InvalidTransitionError(current.status, "suspended");
    }
    const updated: MapaeRecord = { ...suspending, capabilities };

    this.commit(updated, [
      ...events,
      {
        mapaeId,
        agentId: updated.identity.agentId,
        action: "mapae.suspended",
        actorId: options.actorId,
        timestamp: nowIso,
        detail: { reason: options.reason },
      },
    ]);

    return { record: updated, fanOut: results };
  }

  resume(
    mapaeId: string,
    options: LifecycleActionOptions,
  ): { readonly record: MapaeRecord; readonly token: string } {
    const existing = this.requireRecord(mapaeId);
    if (existing.status !== "suspended" || this.suspending.has(existing)) {
      throw new InvalidTransitionError(existing.status, "active");
    }
    assertTransition(existing.status, "active");

    const now = this.clock();
    const nowIso = now.toISOString();
    const updated: MapaeRecord = {
      ...existing,
      version: existing.version + 1,
      status: "active",
      updatedAt: nowIso,
    };

    const token = this.signRecord(updated, now);
    this.commit(updated, [
      {
        mapaeId,
        agentId: updated.identity.agentId,
        action: "mapae.resumed",
        actorId: options.actorId,
        timestamp: nowIso,
        detail: { version: updated.version, reason: options.reason },
      },
    ]);
    return { record: updated, token };
  }

  async revoke(
    mapaeId: string,
    options: LifecycleActionOptions,
  ): Promise<{ readonly record: MapaeRecord; readonly fanOut: readonly FanOutItemResult[] }> {
    const existing = this.requireRecord(mapaeId);
    assertTransition(existing.status, "revoked");

    const now = this.clock();
    const nowIso = now.toISOString();
    const revoked: MapaeRecord = {
      ...existing,
      status: "revoked",
      updatedAt: nowIso,
      revokedAt: nowIso,
      revocationReason: options.reason,
    };
    this.commit(revoked, [
      {
        mapaeId,
        agentId: existing.identity.agentId,
        action: "mapae.revoked",
        actorId: options.actorId,
        timestamp: nowIso,
        detail: { reason: options.reason },
      },
    ]);
    return this.propagateRevocation(revoked, options.actorId, now);
  }

  async retryFailedRevocations(
    mapaeId: string,
    options: LifecycleActionOptions,
  ): Promise<{ readonly record: MapaeRecord; readonly fanOut: readonly FanOutItemResult[] }> {
    const record = this.requireRecord(mapaeId);
    if (record.status !== "revoked" || this.revoking.has(mapaeId)) {
      throw new InvalidTransitionError(record.status, "revoked");
    }
    const now = this.clock();
    this.commit(undefined, [
      {
        mapaeId,
        agentId: record.identity.agentId,
        action: "mapae.revocation_retried",
        actorId: options.actorId,
        timestamp: now.toISOString(),
        detail: { reason: options.reason },
      },
    ]);
    return this.propagateRevocation(record, options.actorId, now);
  }

  private async propagateRevocation(record: MapaeRecord, actorId: string, now: Date) {
    const { mapaeId } = record;
    this.revoking.add(mapaeId);
    try {
      const { results } = await fanOutCapabilityAction("revoke", record, this.registry, now, {
        timeoutMs: this.providerTimeoutMs,
        pendingRevocations: this.pendingRevocations,
        onResult: (item, late) => {
          // Persist each acknowledgement independently, including late completions.
          const current = this.requireRecord(mapaeId);
          const timestamp = this.clock().toISOString();
          const capabilities = { ...current.capabilities, [item.kind]: item.binding };
          this.commit({ ...current, capabilities, updatedAt: timestamp }, [
            {
              mapaeId,
              agentId: current.identity.agentId,
              action: item.ok ? "capability.revoked" : "capability.failed",
              actorId,
              timestamp,
              detail: { kind: item.kind, providerId: item.providerId, error: item.error, late },
            },
          ]);
        },
      });
      return { record: this.requireRecord(mapaeId), fanOut: results };
    } finally {
      this.revoking.delete(mapaeId);
    }
  }

  async verify(token: string, options: VerifyOptions = {}): Promise<VerifyMapaeResult> {
    if (this.storageFailed) return { valid: false, reason: "revoked" };
    return verifyMapaeToken(token, {
      jwks: this.getJwks(),
      expectedIssuer: options.expectedIssuer ?? this.issuer,
      now: this.clock(),
      isRevoked:
        options.checkRevocation === false
          ? undefined
          : (mapaeId, version) => {
              const rec = this.records.get(mapaeId);
              return rec?.status !== "active" || rec.version !== version;
            },
    });
  }

  getMapae(mapaeId: string): MapaeRecord | undefined {
    this.ensureAvailable();
    return this.records.get(mapaeId);
  }

  getAuditLog(mapaeId?: string): readonly AuditEvent[] {
    if (!mapaeId) {
      return [...this.auditLog];
    }
    return this.auditLog.filter((e) => e.mapaeId === mapaeId);
  }

  private requireRecord(mapaeId: string): MapaeRecord {
    const rec = this.getMapae(mapaeId);
    if (!rec) {
      throw new Error(`Mapae not found: ${mapaeId}`);
    }
    return rec;
  }

  private signRecord(record: MapaeRecord, now: Date): string {
    const iat = Math.floor(now.getTime() / 1000);
    const exp = record.expiresAt
      ? Math.floor(Date.parse(record.expiresAt) / 1000)
      : iat + this.defaultTtlSeconds;

    const sanitizedCapabilities: Partial<Record<CapabilityKind, CapabilityBinding>> = {};
    for (const [kind, binding] of Object.entries(record.capabilities) as Array<
      [CapabilityKind, CapabilityBinding | undefined]
    >) {
      if (!binding) continue;
      sanitizedCapabilities[kind] = {
        kind: binding.kind,
        providerId: binding.providerId,
        externalRef: binding.externalRef,
        status: binding.status,
        updatedAt: binding.updatedAt,
      };
    }

    const claims: MapaeTokenClaims = {
      iss: this.issuer,
      sub: record.identity.agentId,
      jti: record.mapaeId,
      ver: record.version,
      iat,
      exp,
      name: record.identity.name,
      sponsorSnapshot: record.identity.sponsor,
      capabilitiesSnapshot: sanitizedCapabilities,
      ...(record.identity.publicKey === undefined
        ? {}
        : { cnf: { jwk: agentPublicKeyToJwk(record.identity.publicKey) } }),
    };

    return signMapaeToken(claims, this.getActiveSigningKey());
  }

  private isResourceInUse(mapaeId: string, binding: CapabilityBinding): boolean {
    for (const record of this.records.values()) {
      if (record.status === "revoked") continue;
      if (record.mapaeId !== mapaeId && binding.externalRef === undefined) continue;
      const current = record.capabilities[binding.kind];
      if (
        current &&
        current.status !== "revoked" &&
        // A failed suspension can still point to a live resource.
        (current.status !== "failed" || current.externalRef !== undefined) &&
        sameResource(current, binding)
      ) {
        return true;
      }
    }
    return false;
  }

  private async revokeBinding(
    mapaeId: string,
    binding: CapabilityBinding,
    provider: CapabilityProvider,
  ): Promise<void> {
    const result = await withProviderTimeout(
      provider.revoke(mapaeId, binding, "binding"),
      this.providerTimeoutMs,
    );
    if (result.status !== "revoked") throw new Error(result.error ?? "Binding cleanup failed");
  }

  private async cleanupBindings(
    mapaeId: string,
    identity: AgentIdentity,
    bindings: readonly CapabilityBinding[],
    actorId: string,
    replaced: boolean,
  ): Promise<void> {
    const outcomes = await Promise.allSettled(
      bindings.map(async (binding) => {
        const { kind, providerId } = binding;
        const provider = this.registry.get(kind, providerId);
        if (!provider) {
          throw new Error(`No provider registered for ${kind}:${providerId}`);
        }
        await this.revokeBinding(mapaeId, binding, provider);
      }),
    );
    const events: NewAuditEvent[] = [];
    for (const [index, outcome] of outcomes.entries()) {
      const { kind, providerId } = bindings[index];
      events.push({
        mapaeId,
        agentId: identity.agentId,
        action: outcome.status === "fulfilled" ? "capability.revoked" : "capability.failed",
        actorId,
        timestamp: this.clock().toISOString(),
        detail: {
          kind,
          providerId,
          replaced,
          error:
            outcome.status === "rejected"
              ? outcome.reason instanceof Error
                ? outcome.reason.message
                : String(outcome.reason)
              : undefined,
        },
      });
    }
    if (events.length && !this.storageFailed) this.commit(undefined, events);
  }

  private async provisionCapabilities(
    mapaeId: string,
    identity: AgentIdentity,
    kinds: readonly CapabilityKind[],
    configs:
      | Readonly<Partial<Record<CapabilityKind, Readonly<Record<string, unknown>>>>>
      | undefined,
    actorId: string,
    now: Date,
  ): Promise<{
    readonly discard: () => Promise<void>;
    readonly events: NewAuditEvent[];
    readonly bindings: Partial<Record<CapabilityKind, CapabilityBinding>>;
    readonly partialFailures: Array<{ readonly kind: CapabilityKind; readonly error: string }>;
  }> {
    const events: NewAuditEvent[] = [];
    const bindings: Partial<Record<CapabilityKind, CapabilityBinding>> = {};
    const partialFailures: Array<{ readonly kind: CapabilityKind; readonly error: string }> = [];
    const nowIso = now.toISOString();

    const providers = kinds.map((kind) => this.registry.get(kind));
    const settled = await Promise.allSettled(
      kinds.map(async (kind, index) => {
        const provider = providers[index];
        if (!provider) {
          throw new Error(`No provider registered for ${kind}`);
        }
        return withProviderTimeout(
          provider.provision({ mapaeId, identity, config: configs?.[kind] }),
          this.providerTimeoutMs,
          async (late) => {
            if (late.status === "failed" || late.status === "revoked") return;
            if (this.isResourceInUse(mapaeId, late)) return;
            if (this.storageFailed) return this.revokeBinding(mapaeId, late, provider);
            await this.cleanupBindings(mapaeId, identity, [late], actorId, false);
          },
        );
      }),
    );

    for (let i = 0; i < kinds.length; i += 1) {
      const kind = kinds[i];
      const outcome = settled[i];
      const binding: CapabilityBinding =
        outcome.status === "fulfilled"
          ? outcome.value
          : {
              kind,
              providerId: providers[i]?.providerId ?? "unregistered",
              status: "failed",
              updatedAt: nowIso,
              error:
                outcome.reason instanceof Error ? outcome.reason.message : String(outcome.reason),
            };
      bindings[kind] = binding;
      if (binding.status !== "failed") {
        events.push({
          mapaeId,
          agentId: identity.agentId,
          action: "capability.provisioned",
          actorId,
          timestamp: nowIso,
          detail: { kind, providerId: binding.providerId },
        });
      } else {
        const message = binding.error ?? `Provisioning failed for ${kind}:${binding.providerId}`;
        partialFailures.push({ kind, error: message });
        events.push({
          mapaeId,
          agentId: identity.agentId,
          action: "capability.failed",
          actorId,
          timestamp: nowIso,
          detail: { kind, error: message },
        });
      }
    }

    // Only the adapter that allocated the resource can safely undo publication failure.
    // No audit write is possible when the store is unavailable.
    const discard = async () => {
      await Promise.allSettled(
        kinds.map(async (kind, i) => {
          const binding = bindings[kind];
          const provider = providers[i];
          if (!binding || !provider || binding.status === "failed" || binding.status === "revoked")
            return;
          if (!this.isResourceInUse(mapaeId, binding)) {
            await this.revokeBinding(mapaeId, binding, provider);
          }
        }),
      );
    };

    return { bindings, partialFailures, events, discard };
  }
}
