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
import { fanOutCapabilityAction, ProviderRegistry, type FanOutItemResult } from "./provider.js";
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

export class MapaeControlPlane {
  private readonly issuer: string;
  private readonly registry: ProviderRegistry;
  private readonly defaultTtlSeconds: number;
  private readonly defaultSigningAlgorithm: SigningAlgorithm;
  private readonly clock: () => Date;

  private readonly keys: SigningKeyPair[] = [];
  private readonly records = new Map<string, MapaeRecord>();
  private readonly auditLog: AuditEvent[] = [];

  constructor(options: MapaeControlPlaneOptions) {
    this.issuer = options.issuer;
    this.registry = options.providers ?? new ProviderRegistry();
    this.defaultTtlSeconds = options.defaultTtlSeconds ?? 86400;
    this.defaultSigningAlgorithm = options.signingAlgorithm ?? "EdDSA";
    this.clock = options.clock ?? (() => new Date());

    this.keys.push(generateSigningKeyPair(undefined, this.clock(), this.defaultSigningAlgorithm));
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
    const idx = this.keys.findIndex((k) => k.kid === current.kid);
    if (idx !== -1) {
      this.keys[idx] = { ...current, retiredAt: now.toISOString() };
    }

    const nextAlg = algorithm ?? current.alg;
    const nextKey = generateSigningKeyPair(undefined, now, nextAlg);
    this.keys.push(nextKey);

    this.recordAudit({
      mapaeId: "control-plane",
      agentId: "control-plane",
      action: "key.rotated",
      actorId,
      timestamp: now.toISOString(),
      detail: { previousKid: current.kid, newKid: nextKey.kid, alg: nextAlg },
    });

    return nextKey;
  }

  async issue(request: IssueMapaeRequest): Promise<IssueMapaeResult> {
    const now = this.clock();
    const nowIso = now.toISOString();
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

    const requestedKinds = request.capabilities ?? [];
    const { bindings, partialFailures } = await this.provisionCapabilities(
      mapaeId,
      identity,
      requestedKinds,
      request.capabilityConfigs,
      request.actorId,
      now,
    );

    const ttl = request.ttlSeconds ?? this.defaultTtlSeconds;
    const expiresAt = new Date(now.getTime() + ttl * 1000).toISOString();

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

    this.records.set(mapaeId, record);
    this.recordAudit({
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
    });

    const token = this.signRecord(record, now);
    return { record, token, partialFailures };
  }

  async reissue(
    mapaeId: string,
    options: ReissueMapaeOptions,
  ): Promise<{ readonly record: MapaeRecord; readonly token: string }> {
    const existing = this.requireRecord(mapaeId);
    assertTransition(existing.status, "rotating");

    const now = this.clock();
    const nowIso = now.toISOString();
    const replaceKinds = options.replaceCapabilities ?? [];

    let nextCapabilities: Partial<Record<CapabilityKind, CapabilityBinding>> = {
      ...existing.capabilities,
    };

    if (replaceKinds.length > 0) {
      const { bindings } = await this.provisionCapabilities(
        mapaeId,
        existing.identity,
        replaceKinds,
        options.capabilityConfigs,
        options.actorId,
        now,
      );

      // Re-check lifecycle state after async provisioning to prevent resurrecting a concurrently revoked/suspended Mapae.
      const latest = this.records.get(mapaeId);
      if (!latest || latest.status !== existing.status) {
        await Promise.allSettled(
          Object.entries(bindings).map(async ([kind, binding]) => {
            if (!binding || binding.status === "failed") return;
            const provider = this.registry.get(kind as CapabilityKind, binding.providerId);
            if (provider) {
              await provider.revoke(mapaeId, binding);
            }
          }),
        );
        throw new InvalidTransitionError(latest?.status ?? "revoked", "active");
      }

      // Revoke replaced provider bindings so old wallet/auth resources are not orphaned.
      const replacedEntries = (
        Object.entries(bindings) as Array<[CapabilityKind, CapabilityBinding | undefined]>
      ).flatMap(([kind, newBinding]) => {
        if (!newBinding || newBinding.status === "failed") return [];
        const oldBinding = existing.capabilities[kind];
        if (
          !oldBinding ||
          oldBinding.status === "revoked" ||
          (oldBinding.providerId === newBinding.providerId &&
            oldBinding.externalRef === newBinding.externalRef)
        ) {
          return [];
        }
        return [{ kind, oldBinding }];
      });

      if (replacedEntries.length > 0) {
        const cleanupOutcomes = await Promise.allSettled(
          replacedEntries.map(async ({ kind, oldBinding }) => {
            const oldProvider = this.registry.get(kind, oldBinding.providerId);
            if (!oldProvider) {
              throw new Error(`No provider registered for ${kind}:${oldBinding.providerId}`);
            }
            await oldProvider.revoke(mapaeId, oldBinding);
          }),
        );

        for (let i = 0; i < replacedEntries.length; i += 1) {
          const { kind, oldBinding } = replacedEntries[i];
          const outcome = cleanupOutcomes[i];
          this.recordAudit({
            mapaeId,
            agentId: existing.identity.agentId,
            action: outcome.status === "fulfilled" ? "capability.revoked" : "capability.failed",
            actorId: options.actorId,
            timestamp: nowIso,
            detail: {
              kind,
              providerId: oldBinding.providerId,
              replaced: true,
              error:
                outcome.status === "rejected"
                  ? outcome.reason instanceof Error
                    ? outcome.reason.message
                    : String(outcome.reason)
                  : undefined,
            },
          });
        }
      }

      nextCapabilities = { ...nextCapabilities, ...bindings };
    }

    assertTransition("rotating", "active");

    const ttl = options.ttlSeconds ?? this.defaultTtlSeconds;
    const updated: MapaeRecord = {
      ...existing,
      version: existing.version + 1,
      status: "active",
      capabilities: nextCapabilities,
      updatedAt: nowIso,
      expiresAt: new Date(now.getTime() + ttl * 1000).toISOString(),
    };

    this.records.set(mapaeId, updated);
    this.recordAudit({
      mapaeId,
      agentId: updated.identity.agentId,
      action: "mapae.reissued",
      actorId: options.actorId,
      timestamp: nowIso,
      detail: { version: updated.version, replaceCapabilities: replaceKinds },
    });

    const token = this.signRecord(updated, now);
    return { record: updated, token };
  }

  async suspend(
    mapaeId: string,
    options: LifecycleActionOptions,
  ): Promise<{ readonly record: MapaeRecord; readonly fanOut: readonly FanOutItemResult[] }> {
    const existing = this.requireRecord(mapaeId);
    assertTransition(existing.status, "suspended");

    const now = this.clock();
    const nowIso = now.toISOString();
    const { capabilities, results } = await fanOutCapabilityAction(
      "suspend",
      existing,
      this.registry,
      now,
    );

    for (const item of results) {
      this.recordAudit({
        mapaeId,
        agentId: existing.identity.agentId,
        action: item.ok ? "capability.suspended" : "capability.failed",
        actorId: options.actorId,
        timestamp: nowIso,
        detail: { kind: item.kind, providerId: item.providerId, error: item.error },
      });
    }

    const updated: MapaeRecord = {
      ...existing,
      status: "suspended",
      capabilities,
      updatedAt: nowIso,
    };

    this.records.set(mapaeId, updated);
    this.recordAudit({
      mapaeId,
      agentId: updated.identity.agentId,
      action: "mapae.suspended",
      actorId: options.actorId,
      timestamp: nowIso,
      detail: { reason: options.reason },
    });

    return { record: updated, fanOut: results };
  }

  resume(
    mapaeId: string,
    options: LifecycleActionOptions,
  ): { readonly record: MapaeRecord; readonly token: string } {
    const existing = this.requireRecord(mapaeId);
    assertTransition(existing.status, "active");

    const now = this.clock();
    const nowIso = now.toISOString();
    const updated: MapaeRecord = {
      ...existing,
      version: existing.version + 1,
      status: "active",
      updatedAt: nowIso,
    };

    this.records.set(mapaeId, updated);
    this.recordAudit({
      mapaeId,
      agentId: updated.identity.agentId,
      action: "mapae.resumed",
      actorId: options.actorId,
      timestamp: nowIso,
      detail: { version: updated.version, reason: options.reason },
    });

    const token = this.signRecord(updated, now);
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
    const { capabilities, results } = await fanOutCapabilityAction(
      "revoke",
      existing,
      this.registry,
      now,
    );

    for (const item of results) {
      this.recordAudit({
        mapaeId,
        agentId: existing.identity.agentId,
        action: item.ok ? "capability.revoked" : "capability.failed",
        actorId: options.actorId,
        timestamp: nowIso,
        detail: { kind: item.kind, providerId: item.providerId, error: item.error },
      });
    }

    const updated: MapaeRecord = {
      ...existing,
      status: "revoked",
      capabilities,
      updatedAt: nowIso,
      revokedAt: nowIso,
      revocationReason: options.reason,
    };

    this.records.set(mapaeId, updated);
    this.recordAudit({
      mapaeId,
      agentId: updated.identity.agentId,
      action: "mapae.revoked",
      actorId: options.actorId,
      timestamp: nowIso,
      detail: { reason: options.reason },
    });

    return { record: updated, fanOut: results };
  }

  async verify(token: string, options: VerifyOptions = {}): Promise<VerifyMapaeResult> {
    return verifyMapaeToken(token, {
      jwks: this.getJwks(),
      expectedIssuer: options.expectedIssuer ?? this.issuer,
      now: this.clock(),
      isRevoked:
        options.checkRevocation === false
          ? undefined
          : (mapaeId, version) => {
              const rec = this.records.get(mapaeId);
              if (!rec) return false;
              return (
                rec.status === "revoked" || rec.status === "suspended" || rec.version !== version
              );
            },
    });
  }

  getMapae(mapaeId: string): MapaeRecord | undefined {
    return this.records.get(mapaeId);
  }

  getAuditLog(mapaeId?: string): readonly AuditEvent[] {
    if (!mapaeId) {
      return [...this.auditLog];
    }
    return this.auditLog.filter((e) => e.mapaeId === mapaeId);
  }

  private requireRecord(mapaeId: string): MapaeRecord {
    const rec = this.records.get(mapaeId);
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
    readonly bindings: Partial<Record<CapabilityKind, CapabilityBinding>>;
    readonly partialFailures: Array<{ readonly kind: CapabilityKind; readonly error: string }>;
  }> {
    const bindings: Partial<Record<CapabilityKind, CapabilityBinding>> = {};
    const partialFailures: Array<{ readonly kind: CapabilityKind; readonly error: string }> = [];
    const nowIso = now.toISOString();

    const settled = await Promise.allSettled(
      kinds.map(async (kind) => {
        const provider = this.registry.get(kind);
        if (!provider) {
          throw new Error(`No provider registered for ${kind}`);
        }
        const binding = await provider.provision({
          mapaeId,
          identity,
          config: configs?.[kind],
        });
        return { kind, binding };
      }),
    );

    for (let i = 0; i < kinds.length; i += 1) {
      const kind = kinds[i];
      const outcome = settled[i];
      if (outcome.status === "fulfilled") {
        bindings[kind] = outcome.value.binding;
        this.recordAudit({
          mapaeId,
          agentId: identity.agentId,
          action: "capability.provisioned",
          actorId,
          timestamp: nowIso,
          detail: { kind, providerId: outcome.value.binding.providerId },
        });
      } else {
        const message =
          outcome.reason instanceof Error ? outcome.reason.message : String(outcome.reason);
        bindings[kind] = {
          kind,
          providerId: this.registry.get(kind)?.providerId ?? "unregistered",
          status: "failed",
          updatedAt: nowIso,
          error: message,
        };
        partialFailures.push({ kind, error: message });
        this.recordAudit({
          mapaeId,
          agentId: identity.agentId,
          action: "capability.failed",
          actorId,
          timestamp: nowIso,
          detail: { kind, error: message },
        });
      }
    }

    return { bindings, partialFailures };
  }

  private recordAudit(event: Omit<AuditEvent, "eventId">): void {
    this.auditLog.push({
      eventId: `evt_${randomUUID().slice(0, 12)}`,
      ...event,
    });
  }
}
