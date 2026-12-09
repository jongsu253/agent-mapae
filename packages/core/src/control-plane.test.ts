import { describe, it } from "vitest";
import assert from "node:assert/strict";
import {
  InvalidTransitionError,
  MapaeControlPlane,
  ProviderRegistry,
  type CapabilityBinding,
  type CapabilityProvider,
} from "./index.js";

function makeStubProvider(
  kind: CapabilityProvider["kind"],
  providerId: string,
  options: { failProvision?: boolean; failRevoke?: boolean } = {},
): CapabilityProvider {
  return {
    kind,
    providerId,
    async provision(ctx): Promise<CapabilityBinding> {
      if (options.failProvision) {
        throw new Error(`${providerId} provision error`);
      }
      return {
        kind,
        providerId,
        externalRef: `${providerId}:${ctx.identity.agentId}`,
        status: "active",
        updatedAt: new Date().toISOString(),
      };
    },
    async suspend(_mapaeId, binding): Promise<CapabilityBinding> {
      return { ...binding, status: "suspended", updatedAt: new Date().toISOString() };
    },
    async revoke(_mapaeId, binding): Promise<CapabilityBinding> {
      if (options.failRevoke) {
        throw new Error(`${providerId} revoke error`);
      }
      return { ...binding, status: "revoked", updatedAt: new Date().toISOString() };
    },
    async getStatus(_mapaeId, binding) {
      return binding.status;
    },
  };
}

describe("MapaeControlPlane", () => {
  it("handles partial failures on issue without blocking activation", async () => {
    const registry = new ProviderRegistry()
      .register(makeStubProvider("email", "stub-email"))
      .register(makeStubProvider("phone", "stub-phone", { failProvision: true }));

    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers: registry });
    const issued = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1", domain: "example.com" },
      actorId: "usr_1",
      capabilities: ["email", "phone", "wallet"],
    });

    assert.equal(issued.record.status, "active");
    assert.equal(issued.record.capabilities.email?.status, "active");
    assert.equal(issued.record.capabilities.phone?.status, "failed");
    assert.equal(issued.record.capabilities.wallet?.status, "failed");
    assert.equal(issued.partialFailures.length, 2);

    const verified = await cp.verify(issued.token);
    assert.equal(verified.valid, true);
  });

  it("preserves agentId across reissue and provider swap", async () => {
    const registry = new ProviderRegistry().register(makeStubProvider("email", "email-v1"));
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers: registry });

    const issued = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1", domain: "example.com" },
      actorId: "usr_1",
      capabilities: ["email"],
    });

    registry.replace(makeStubProvider("email", "email-v2"));
    const reissued = await cp.reissue(issued.record.mapaeId, {
      actorId: "usr_1",
      replaceCapabilities: ["email"],
    });

    assert.equal(reissued.record.identity.agentId, issued.record.identity.agentId);
    assert.equal(reissued.record.version, 2);
    assert.equal(reissued.record.capabilities.email?.providerId, "email-v2");
  });

  it("supports suspend/resume and kill-switch revoke fan-out", async () => {
    const registry = new ProviderRegistry()
      .register(makeStubProvider("email", "stub-email"))
      .register(makeStubProvider("wallet", "stub-wallet", { failRevoke: true }));

    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers: registry });
    const issued = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      capabilities: ["email", "wallet"],
    });

    const suspended = await cp.suspend(issued.record.mapaeId, {
      actorId: "usr_1",
      reason: "maintenance",
    });
    assert.equal(suspended.record.status, "suspended");
    assert.equal(suspended.record.capabilities.email?.status, "suspended");

    const checkSuspended = await cp.verify(issued.token);
    assert.deepEqual(checkSuspended, { valid: false, reason: "revoked" });

    const resumed = cp.resume(issued.record.mapaeId, { actorId: "usr_1" });
    assert.equal(resumed.record.status, "active");
    assert.equal(resumed.record.version, 2);
    assert.equal((await cp.verify(resumed.token)).valid, true);

    const revoked = await cp.revoke(issued.record.mapaeId, {
      actorId: "usr_1",
      reason: "compromised",
    });
    assert.equal(revoked.record.status, "revoked");
    assert.equal(revoked.record.capabilities.email?.status, "revoked");
    assert.equal(revoked.record.capabilities.wallet?.status, "failed");

    await assert.rejects(
      () => cp.reissue(issued.record.mapaeId, { actorId: "usr_1" }),
      InvalidTransitionError,
    );
  });

  it("routes revoke to the original providerId during zero-downtime multi-provider coexistence", async () => {
    const revokedBy: string[] = [];
    const makeTrackedProvider = (providerId: string): CapabilityProvider => ({
      ...makeStubProvider("email", providerId),
      async revoke(_mapaeId, binding) {
        revokedBy.push(providerId);
        return { ...binding, status: "revoked", updatedAt: new Date().toISOString() };
      },
    });

    const registry = new ProviderRegistry().register(makeTrackedProvider("email-v1"));
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers: registry });

    const agentA = await cp.issue({
      name: "AgentA",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      capabilities: ["email"],
    });
    assert.equal(agentA.record.capabilities.email?.providerId, "email-v1");

    registry.register(makeTrackedProvider("email-v2"), { setDefault: true });
    const agentB = await cp.issue({
      name: "AgentB",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      capabilities: ["email"],
    });
    assert.equal(agentB.record.capabilities.email?.providerId, "email-v2");

    await cp.revoke(agentA.record.mapaeId, { actorId: "usr_1" });
    await cp.revoke(agentB.record.mapaeId, { actorId: "usr_1" });
    assert.deepEqual(revokedBy, ["email-v1", "email-v2"]);
  });

  it("rejects previous token versions after reissue and suspend/resume, and omits capability error from signed claims", async () => {
    const registry = new ProviderRegistry()
      .register(makeStubProvider("email", "email-v1"))
      .register(makeStubProvider("phone", "phone-v1", { failProvision: true }));
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers: registry });

    const v1 = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      capabilities: ["email", "phone"],
    });

    // Signed token claims must not leak raw provider error text
    const decodedPayload = JSON.parse(
      Buffer.from(v1.token.split(".")[1], "base64url").toString("utf8"),
    ) as { capabilitiesSnapshot: { phone?: { error?: string } } };
    assert.equal(decodedPayload.capabilitiesSnapshot.phone?.error, undefined);

    const v2 = await cp.reissue(v1.record.mapaeId, { actorId: "usr_1" });
    assert.deepEqual(await cp.verify(v1.token), { valid: false, reason: "revoked" });
    assert.equal((await cp.verify(v2.token)).valid, true);

    await cp.suspend(v1.record.mapaeId, { actorId: "usr_1" });
    const v3 = cp.resume(v1.record.mapaeId, { actorId: "usr_1" });
    assert.deepEqual(await cp.verify(v2.token), { valid: false, reason: "revoked" });
    assert.equal((await cp.verify(v3.token)).valid, true);
  });

  it("fails cleanly on revoke when original providerId is missing instead of calling another provider", async () => {
    let wrongProviderCalled = false;
    const v1 = makeStubProvider("email", "email-v1");
    const v2: CapabilityProvider = {
      ...makeStubProvider("email", "email-v2"),
      async revoke(_id, binding) {
        wrongProviderCalled = true;
        return { ...binding, status: "revoked", updatedAt: new Date().toISOString() };
      },
    };

    const cp1 = new MapaeControlPlane({
      issuer: "https://mapae.test",
      providers: new ProviderRegistry().register(v1),
    });
    const issued = await cp1.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      capabilities: ["email"],
    });

    // Simulate a registry that only has email-v2 (missing email-v1)
    const { fanOutCapabilityAction } = await import("./index.js");
    const fanOut = await fanOutCapabilityAction(
      "revoke",
      issued.record,
      new ProviderRegistry().register(v2),
    );
    assert.equal(wrongProviderCalled, false);
    assert.equal(fanOut.results[0].ok, false);
    assert.match(fanOut.results[0].error ?? "", /email:email-v1/);
  });

  it("prevents async reissue from resurrecting a concurrently revoked Mapae and revokes orphaned bindings", async () => {
    const revokedRefs: string[] = [];
    let releaseProvision!: () => void;
    const provisionStarted = new Promise<void>((resolve) => {
      // resolved when slow provider starts provisioning
      releaseProvision = resolve;
    });
    let allowProvisionFinish!: () => void;
    const provisionGate = new Promise<void>((resolve) => {
      allowProvisionFinish = resolve;
    });

    const slowEmail: CapabilityProvider = {
      kind: "email",
      providerId: "email-slow",
      async provision(ctx) {
        releaseProvision();
        await provisionGate;
        return {
          kind: "email",
          providerId: "email-slow",
          externalRef: `${ctx.mapaeId}-slow`,
          status: "active",
          updatedAt: new Date().toISOString(),
        };
      },
      async suspend(_id, b) {
        return { ...b, status: "suspended", updatedAt: new Date().toISOString() };
      },
      async revoke(_id, b) {
        revokedRefs.push(b.externalRef ?? "");
        return { ...b, status: "revoked", updatedAt: new Date().toISOString() };
      },
      async getStatus(_id, b) {
        return b.status;
      },
    };

    const fastEmail: CapabilityProvider = {
      kind: "email",
      providerId: "email-fast",
      async provision(ctx) {
        return {
          kind: "email",
          providerId: "email-fast",
          externalRef: `${ctx.mapaeId}-fast`,
          status: "active",
          updatedAt: new Date().toISOString(),
        };
      },
      async suspend(_id, b) {
        return { ...b, status: "suspended", updatedAt: new Date().toISOString() };
      },
      async revoke(_id, b) {
        revokedRefs.push(b.externalRef ?? "");
        return { ...b, status: "revoked", updatedAt: new Date().toISOString() };
      },
      async getStatus(_id, b) {
        return b.status;
      },
    };

    const registry = new ProviderRegistry().register(fastEmail);
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers: registry });
    const issued = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      capabilities: ["email"],
    });

    registry.register(slowEmail, { setDefault: true });
    const reissuePromise = cp.reissue(issued.record.mapaeId, {
      actorId: "usr_1",
      replaceCapabilities: ["email"],
    });
    await provisionStarted;
    await cp.revoke(issued.record.mapaeId, { actorId: "usr_1", reason: "compromised" });
    allowProvisionFinish();

    await assert.rejects(reissuePromise, /revoked/);
    assert.equal(cp.getMapae(issued.record.mapaeId)?.status, "revoked");
    assert.equal(revokedRefs.includes(`${issued.record.mapaeId}-fast`), true);
    assert.equal(revokedRefs.includes(`${issued.record.mapaeId}-slow`), true);
  });

  it("revokes replaced capability bindings on reissue and excludes metadata from signed claims", async () => {
    const revokedProviders: string[] = [];
    const makeMetaProvider = (providerId: string): CapabilityProvider => ({
      kind: "wallet",
      providerId,
      async provision(ctx) {
        return {
          kind: "wallet",
          providerId,
          externalRef: `${ctx.mapaeId}-${providerId}`,
          status: "active",
          updatedAt: new Date().toISOString(),
          metadata: { internalSecretRef: "vault://secret" },
        };
      },
      async suspend(_id, b) {
        return { ...b, status: "suspended", updatedAt: new Date().toISOString() };
      },
      async revoke(_id, b) {
        revokedProviders.push(providerId);
        return { ...b, status: "revoked", updatedAt: new Date().toISOString() };
      },
      async getStatus(_id, b) {
        return b.status;
      },
    });

    const registry = new ProviderRegistry().register(makeMetaProvider("wallet-v1"));
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers: registry });
    const v1 = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      capabilities: ["wallet"],
    });

    const payload = JSON.parse(
      Buffer.from(v1.token.split(".")[1], "base64url").toString("utf8"),
    ) as { capabilitiesSnapshot: { wallet?: { metadata?: unknown } } };
    assert.equal(payload.capabilitiesSnapshot.wallet?.metadata, undefined);

    registry.register(makeMetaProvider("wallet-v2"), { setDefault: true });
    await cp.reissue(v1.record.mapaeId, {
      actorId: "usr_1",
      replaceCapabilities: ["wallet"],
    });
    assert.deepEqual(revokedProviders, ["wallet-v1"]);
  });
});
