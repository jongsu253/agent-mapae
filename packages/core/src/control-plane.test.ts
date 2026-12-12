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

function gate() {
  let start!: () => void;
  let release!: () => void;
  const started = new Promise<void>((resolve) => {
    start = resolve;
  });
  const finish = new Promise<void>((resolve) => {
    release = resolve;
  });
  return {
    started,
    release,
    wait() {
      start();
      return finish;
    },
  };
}

const actor = { actorId: "usr_1" };
const emailRequest = {
  ...actor,
  name: "Zero",
  sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
  capabilities: ["email"],
} as const;
const replaceEmail = { ...actor, replaceCapabilities: ["email"] } as const;

describe("MapaeControlPlane", () => {
  it("keeps revocation terminal when a slow suspension finishes last", async () => {
    const suspension = gate();
    const email = makeStubProvider("email", "email-v1");
    const providers = new ProviderRegistry().register({
      ...email,
      async suspend(id, binding) {
        await suspension.wait();
        return email.suspend(id, binding);
      },
    });
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers });
    const {
      record: { mapaeId },
    } = await cp.issue(emailRequest);
    const pending = cp.suspend(mapaeId, actor);
    await suspension.started;
    assert.throws(() => cp.resume(mapaeId, actor), InvalidTransitionError);
    const revoked = await cp.revoke(mapaeId, { ...actor, reason: "compromised" });
    suspension.release();
    const [result] = await Promise.allSettled([pending]);

    assert.equal(cp.getMapae(mapaeId)?.status, "revoked");
    assert.deepEqual(cp.getMapae(mapaeId), revoked.record);
    assert.equal(result.status, "rejected");
    assert.ok(result.reason instanceof InvalidTransitionError);
    assert.throws(() => cp.resume(mapaeId, actor), InvalidTransitionError);
    assert.equal(
      cp.getAuditLog(mapaeId).some((e) => e.action === "mapae.suspended"),
      false,
    );
  });

  it("revokes the replacement without waiting for cleanup of the previous binding", async () => {
    const cleanup = gate();
    const revoked: string[] = [];
    const original = makeStubProvider("email", "email-v1");
    const replacement = makeStubProvider("email", "email-v2");
    const providers = new ProviderRegistry().register({
      ...original,
      async revoke(id, binding) {
        revoked.push(binding.providerId);
        if (revoked.length === 1) await cleanup.wait();
        return original.revoke(id, binding);
      },
    });
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers });
    const {
      record: { mapaeId },
    } = await cp.issue(emailRequest);
    providers.replace({
      ...replacement,
      async revoke(id, binding) {
        revoked.push(binding.providerId);
        return replacement.revoke(id, binding);
      },
    });
    const pending = cp.reissue(mapaeId, replaceEmail);
    await cleanup.started;
    const terminal = await cp.revoke(mapaeId, actor);
    const revokedBeforeCleanup = [...revoked];
    cleanup.release();
    const [result] = await Promise.allSettled([pending]);

    assert.equal(cp.getMapae(mapaeId)?.status, "revoked");
    assert.deepEqual(cp.getMapae(mapaeId), terminal.record);
    assert.deepEqual(revokedBeforeCleanup, ["email-v1", "email-v2"]);
    assert.equal(result.status, "rejected");
    assert.ok(result.reason instanceof InvalidTransitionError);
    assert.equal(
      cp.getAuditLog(mapaeId).some((e) => e.action === "mapae.reissued"),
      false,
    );
  });

  it("blocks replacement and invalidates tokens as soon as revocation starts", async () => {
    const revocation = gate();
    const email = makeStubProvider("email", "email-v1");
    const providers = new ProviderRegistry().register({
      ...email,
      async revoke(id, binding) {
        await revocation.wait();
        return email.revoke(id, binding);
      },
    });
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers });
    const {
      record: { mapaeId },
      token,
    } = await cp.issue(emailRequest);
    let provisions = 0;
    const wallet = makeStubProvider("wallet", "wallet-v1");
    providers.register({
      ...wallet,
      async provision(ctx) {
        provisions++;
        return wallet.provision(ctx);
      },
    });
    const pending = cp.revoke(mapaeId, actor);
    await revocation.started;
    const verified = await cp.verify(token);
    const [attempt] = await Promise.allSettled([
      cp.reissue(mapaeId, { ...actor, replaceCapabilities: ["wallet"] }),
    ]);
    revocation.release();
    await pending;
    assert.equal(provisions, 0);
    assert.equal(attempt.status, "rejected");
    assert.ok(attempt.reason instanceof InvalidTransitionError);
    assert.deepEqual(verified, { valid: false, reason: "revoked" });
  });

  it("rejects overlapping reissues without allocating two resources or reusing a version", async () => {
    const provision = gate();
    const providers = new ProviderRegistry().register(makeStubProvider("email", "email-v1"));
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers });
    const {
      record: { mapaeId },
      token,
    } = await cp.issue(emailRequest);
    let provisions = 0;
    const email = makeStubProvider("email", "email-v2");
    providers.replace({
      ...email,
      async provision(ctx) {
        const ref = String(++provisions);
        await provision.wait();
        return { ...(await email.provision(ctx)), externalRef: ref };
      },
    });
    const pending = cp.reissue(mapaeId, replaceEmail);
    await provision.started;
    assert.equal(cp.getMapae(mapaeId)?.status, "rotating");
    assert.deepEqual(await cp.verify(token), { valid: false, reason: "revoked" });
    assert.equal((await cp.verify(token, { checkRevocation: false })).valid, true);
    assert.throws(() => cp.resume(mapaeId, actor), InvalidTransitionError);
    const overlapping = cp.reissue(mapaeId, replaceEmail);
    const refresh = cp.reissue(mapaeId, actor);
    provision.release();
    const [first, second, third] = await Promise.allSettled([pending, overlapping, refresh]);
    assert.equal(provisions, 1);
    assert.equal(first.status, "fulfilled");
    for (const attempt of [second, third]) {
      assert.equal(attempt.status, "rejected");
      assert.ok(attempt.reason instanceof InvalidTransitionError);
    }
    assert.equal(first.value.record.version, 2);
    assert.equal(cp.getMapae(mapaeId)?.capabilities.email?.externalRef, "1");
    assert.equal((await cp.reissue(mapaeId, actor)).record.version, 3);
    assert.equal((await cp.verify(first.value.token)).valid, false);
  });

  it("provisions each kind once per issue and replacement", async () => {
    let provisions = 0;
    const revoked: string[] = [];
    const email = makeStubProvider("email", "email-v1");
    const providers = new ProviderRegistry().register({
      ...email,
      async provision(ctx) {
        return { ...(await email.provision(ctx)), externalRef: String(++provisions) };
      },
      async revoke(id, binding) {
        revoked.push(binding.externalRef!);
        return email.revoke(id, binding);
      },
    });
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers });
    const {
      record: { mapaeId },
      partialFailures,
    } = await cp.issue({
      ...emailRequest,
      capabilities: ["email", "email", "phone", "phone"],
    });
    const issuedCount = provisions;
    await cp.reissue(mapaeId, { ...actor, replaceCapabilities: ["email", "email"] });
    assert.equal(issuedCount, 1);
    assert.equal(provisions, 2);
    assert.equal(partialFailures.length, 1);
    assert.deepEqual(revoked, ["1"]);
    assert.equal(
      cp.getAuditLog(mapaeId).filter((e) => e.action === "capability.provisioned").length,
      2,
    );
  });

  it("retains the original binding for later revocation when a replacement fails", async () => {
    const revoked: CapabilityBinding[] = [];
    const email = makeStubProvider("email", "email-v1");
    const providers = new ProviderRegistry().register({
      ...email,
      async revoke(id, binding) {
        revoked.push(binding);
        return email.revoke(id, binding);
      },
    });
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers });
    const { record } = await cp.issue(emailRequest);
    providers.replace(makeStubProvider("email", "email-v2", { failProvision: true }));
    providers.register(makeStubProvider("wallet", "wallet-v1"));
    const next = await cp.reissue(record.mapaeId, {
      ...actor,
      replaceCapabilities: ["email", "wallet", "phone"],
    });
    assert.deepEqual(next.record.capabilities.email, record.capabilities.email);
    assert.equal(next.record.capabilities.wallet?.status, "active");
    assert.equal(next.record.capabilities.phone?.status, "failed");
    assert.equal(
      cp.getAuditLog(record.mapaeId).filter((e) => e.action === "capability.failed").length,
      2,
    );
    await cp.revoke(record.mapaeId, actor);
    assert.deepEqual(revoked, [record.capabilities.email]);
  });

  it("audits an explicit failed replacement as a failure and preserves the old binding", async () => {
    const providers = new ProviderRegistry().register(makeStubProvider("email", "email-v1"));
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers });
    const { record } = await cp.issue(emailRequest);
    const email = makeStubProvider("email", "email-v2");
    providers.replace({
      ...email,
      async provision(ctx) {
        return { ...(await email.provision(ctx)), status: "failed", error: "unavailable" };
      },
    });
    const next = await cp.reissue(record.mapaeId, replaceEmail);
    assert.deepEqual(next.record.capabilities.email, record.capabilities.email);
    assert.deepEqual(
      cp
        .getAuditLog(record.mapaeId)
        .slice(-2)
        .map((e) => e.action),
      ["capability.failed", "mapae.reissued"],
    );
  });

  it("discards a delayed replacement after suspend and resume even when status is active again", async () => {
    const provision = gate();
    const providers = new ProviderRegistry().register(makeStubProvider("email", "email-v1"));
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers });
    const {
      record: { mapaeId },
    } = await cp.issue(emailRequest);
    const email = makeStubProvider("email", "email-v2");
    const revoked: string[] = [];
    providers.replace({
      ...email,
      async provision(ctx) {
        await provision.wait();
        return email.provision(ctx);
      },
      async revoke(id, binding) {
        revoked.push(binding.providerId);
        return email.revoke(id, binding);
      },
    });
    const pending = cp.reissue(mapaeId, replaceEmail);
    await provision.started;
    await cp.suspend(mapaeId, actor);
    const resumed = cp.resume(mapaeId, actor);
    provision.release();
    await assert.rejects(pending, InvalidTransitionError);
    assert.deepEqual(cp.getMapae(mapaeId), resumed.record);
    assert.deepEqual(revoked, ["email-v2"]);
    assert.equal((await cp.verify(resumed.token)).valid, true);
  });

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
    const scopes: (string | undefined)[] = [];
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
      async revoke(_id, b, scope) {
        scopes.push(scope);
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
      async revoke(_id, b, scope) {
        scopes.push(scope);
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
    assert.deepEqual(scopes, [undefined, "binding"]);
  });

  it("revokes replaced capability bindings on reissue and excludes metadata from signed claims", async () => {
    const revokedProviders: string[] = [];
    const scopes: (string | undefined)[] = [];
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
      async revoke(_id, b, scope) {
        scopes.push(scope);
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
    assert.deepEqual(scopes, ["binding"]);
  });
});
