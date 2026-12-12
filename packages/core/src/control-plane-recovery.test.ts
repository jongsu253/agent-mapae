import assert from "node:assert/strict";
import { afterEach, describe, it, vi } from "vitest";
import {
  InvalidTransitionError,
  MapaeControlPlane,
  fanOutCapabilityAction,
  ProviderRegistry,
  type CapabilityBinding,
  type CapabilityProvider,
  type ControlPlaneState,
  type ControlPlaneStore,
} from "./index.js";

const actor = { actorId: "admin" };
const issuer = "https://test.local";
const request = {
  ...actor,
  name: "Agent",
  sponsor: { organizationId: "org", sponsorId: "sponsor" },
  capabilities: ["email", "phone"],
} as const;
const replace = { ...actor, replaceCapabilities: ["email"] } as const;

class MemoryStore implements ControlPlaneStore {
  state?: ControlPlaneState;
  fail = false;

  load() {
    return this.state;
  }

  save(state: ControlPlaneState) {
    if (this.fail) throw new Error("Storage unavailable");
    this.state = state;
  }
}

function provider(
  kind: "email" | "phone" | "wallet",
  providerId: string = kind,
): CapabilityProvider {
  return {
    kind,
    providerId,
    async provision() {
      return {
        kind,
        providerId,
        status: "active",
        externalRef: kind,
        updatedAt: new Date().toISOString(),
      };
    },
    async suspend(_, binding) {
      return { ...binding, status: "suspended" };
    },
    async revoke(_, binding) {
      return { ...binding, status: "revoked" };
    },
    async getStatus(_, binding) {
      return binding.status;
    },
  };
}

function pendingBinding() {
  let resolve!: (binding: CapabilityBinding) => void;
  const promise = new Promise<CapabilityBinding>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

function setup(email = provider("email"), providerTimeoutMs?: number) {
  const store = new MemoryStore();
  const providers = new ProviderRegistry().register(email).register(provider("phone"));
  const restart = () => new MapaeControlPlane({ issuer, providers, store, providerTimeoutMs });
  return { cp: restart(), store, providers, restart };
}

afterEach(() => vi.useRealTimers());

describe("durable control plane", () => {
  it("recovers key history, versions, state and audit together and refuses an issuer change", async () => {
    const { cp, store, restart } = setup();
    const { record, token } = await cp.issue(request);
    const { mapaeId } = record;
    const snapshot = store.state;
    cp.rotateSigningKey(actor.actorId);
    const restored = restart();
    assert.deepEqual(restored.getJwks(), cp.getJwks());
    assert.equal((await restored.verify(token)).valid, true);
    assert.equal(snapshot?.keys.length, 1);
    assert.equal(snapshot.keys[0].retiredAt, undefined);
    assert.equal(snapshot.auditLog.length, 3);
    assert.throws(() => new MapaeControlPlane({ issuer: "other", store }), /issuer/i);
    await restored.suspend(mapaeId, actor);
    const suspended = restart();
    assert.equal((await suspended.verify(token)).valid, false);
    const resumed = suspended.resume(mapaeId, actor);
    assert.equal((await restart().verify(resumed.token)).valid, true);
    const next = await suspended.reissue(mapaeId, actor);
    assert.equal((await restart().verify(resumed.token)).valid, false);
    assert.deepEqual(restart().getMapae(mapaeId), next.record);
    assert.deepEqual(restart().getAuditLog(), suspended.getAuditLog());
  });

  it("fails closed on write errors and does not leak failed changes into the last snapshot", async () => {
    const { cp, store, providers } = setup();
    const { record, token } = await cp.issue(request);
    const remote = vi.spyOn(providers.get("email")!, "revoke");
    const snapshot = store.state;
    store.fail = true;
    await assert.rejects(cp.revoke(record.mapaeId, actor), /storage/i);
    assert.equal(remote.mock.calls.length, 0);
    assert.equal((await cp.verify(token)).valid, false);
    assert.equal((await cp.verify(token, { checkRevocation: false })).valid, false);
    assert.throws(() => cp.rotateSigningKey(actor.actorId), /storage/i);
    await assert.rejects(cp.issue(request), /storage/i);
    assert.equal(store.state, snapshot);
    assert.deepEqual(store.state?.records, [record]);
    assert.equal(store.state?.auditLog.length, 3);
  });

  it("surfaces a save failure while handling a provider acknowledgement and retains the revocation intent", async () => {
    const { cp, store, restart } = setup();
    const { record } = await cp.issue(request);
    const pending = cp.revoke(record.mapaeId, actor);
    store.fail = true;
    await assert.rejects(pending, /storage/i);
    assert.throws(() => cp.getMapae(record.mapaeId), /storage/i);
    assert.equal(store.state?.records[0].status, "revoked");
    assert.equal(store.state?.auditLog.at(-1)?.action, "mapae.revoked");
    store.fail = false;
    const retry = await restart().retryFailedRevocations(record.mapaeId, actor);
    assert.deepEqual(
      retry.fanOut.map((item) => item.ok),
      [true, true],
    );
  });

  it("skips empty slots and never routes a missing original provider to the default", async () => {
    const { cp } = setup();
    const { record } = await cp.issue(request);
    const other = provider("email", "new");
    const wrong = vi.spyOn(other, "revoke");
    const { results } = await fanOutCapabilityAction(
      "revoke",
      { ...record, capabilities: { ...record.capabilities, phone: undefined } },
      new ProviderRegistry().register(other),
    );
    assert.equal(results.length, 1);
    assert.match(results[0].error!, /email:email/);
    assert.equal(wrong.mock.calls.length, 0);
  });

  it("keeps an interrupted rotation suspended across subsequent restarts", async () => {
    const { cp, providers, restart } = setup();
    const { record, token } = await cp.issue(request);
    const { mapaeId } = record;
    const gate = pendingBinding();
    providers.replace({ ...provider("email"), provision: () => gate.promise });
    const rotating = cp.reissue(mapaeId, replace);
    const restored = restart();
    assert.equal(restored.getMapae(mapaeId)?.status, "suspended");
    assert.equal((await restored.verify(token)).valid, false);
    assert.equal(restored.getAuditLog(mapaeId).at(-1)?.action, "mapae.suspended");
    assert.equal(restart().getMapae(mapaeId)?.status, "suspended");
    gate.resolve(record.capabilities.email!);
    await rotating;
  });

  it("persists revocation before calling providers and retries only unfinished work after restart", async () => {
    vi.useFakeTimers();
    const gate = pendingBinding();
    const { cp, providers, store } = setup({ ...provider("email"), revoke: () => gate.promise });
    const { record, token } = await cp.issue(request);
    const { mapaeId } = record;
    const pending = cp.revoke(mapaeId, { ...actor, reason: "lost" });
    assert.equal(store.state?.records[0].status, "revoked");
    assert.equal(store.state.auditLog.at(-1)?.action, "mapae.revoked");
    await vi.advanceTimersByTimeAsync(0);
    const copy = new MemoryStore();
    copy.state = store.state;
    const phone = vi.spyOn(providers.get("phone")!, "revoke");
    providers.replace(provider("email"));
    const restored = new MapaeControlPlane({ issuer, store: copy, providers });
    assert.equal((await restored.verify(token)).valid, false);
    const retry = await restored.retryFailedRevocations(mapaeId, actor);
    assert.deepEqual(
      retry.fanOut.map((item) => item.kind),
      ["email"],
    );
    assert.equal(phone.mock.calls.length, 0);
    assert.equal(retry.record.revocationReason, "lost");
    assert.equal(retry.record.version, 1);
    assert.equal(retry.record.status, "revoked");
    assert.equal(copy.state?.records[0].capabilities.email?.status, "revoked");
    gate.resolve({ ...record.capabilities.email!, status: "revoked" });
    await pending;
  });

  it("treats explicit failure as retryable, targets the original provider and excludes overlaps", async () => {
    const gate = pendingBinding();
    const email = provider("email");
    const revoke = vi
      .fn<CapabilityProvider["revoke"]>()
      .mockImplementationOnce(async (_, binding) => ({
        ...binding,
        status: "failed",
        error: "offline",
      }))
      .mockImplementation(() => gate.promise);
    const { cp, providers, restart } = setup({ ...email, revoke });
    const { record } = await cp.issue(request);
    const { mapaeId } = record;
    const first = await cp.revoke(mapaeId, actor);
    assert.equal(first.fanOut[0].ok, false);
    const other = provider("email", "other");
    const wrong = vi.spyOn(other, "revoke");
    providers.replace(other);
    const retry = cp.retryFailedRevocations(mapaeId, { actorId: "operator" });
    await assert.rejects(cp.retryFailedRevocations(mapaeId, actor), InvalidTransitionError);
    assert.equal(revoke.mock.calls.length, 2);
    gate.resolve({ ...record.capabilities.email!, status: "revoked" });
    assert.equal((await retry).fanOut[0].ok, true);
    assert.equal(wrong.mock.calls.length, 0);
    const restored = restart();
    assert.equal(restored.getAuditLog(mapaeId).at(-1)?.actorId, "operator");
    assert.deepEqual((await restored.retryFailedRevocations(mapaeId, actor)).fanOut, []);
    assert.equal(revoke.mock.calls.length, 2);
    const active = await restored.issue(request);
    await assert.rejects(
      restored.retryFailedRevocations(active.record.mapaeId, actor),
      InvalidTransitionError,
    );
  });
});

describe("unpublished allocations", () => {
  it("releases a wallet through its allocating adapter when issuance cannot be saved", async () => {
    const { cp, providers, store } = setup();
    const active = new Set<string>();
    const wallet = provider("wallet");
    const replacement = provider("wallet");
    const wrong = vi.spyOn(replacement, "revoke");
    const revoke = vi.fn<CapabilityProvider["revoke"]>(async (id, binding, scope) => {
      active.delete(id);
      return wallet.revoke(id, binding, scope);
    });
    providers.register({
      ...wallet,
      async provision(context) {
        active.add(context.mapaeId);
        providers.replace(replacement);
        return wallet.provision(context);
      },
      revoke,
    });
    const save = vi.spyOn(store, "save");
    store.fail = true;
    await assert.rejects(cp.issue({ ...request, capabilities: ["wallet"] }), /Storage unavailable/);
    assert.equal(active.size, 0);
    assert.equal(revoke.mock.calls.length, 1);
    assert.equal(revoke.mock.calls[0][2], "binding");
    assert.equal(wrong.mock.calls.length, 0);
    assert.equal(save.mock.calls.length, 1);
    assert.deepEqual(store.state?.records, []);
  });

  it("skips shared and failed bindings and preserves the save error when cleanup times out or fails", async () => {
    vi.useFakeTimers();
    const { cp, providers, store } = setup(provider("email"), 10);
    await cp.issue({ ...request, capabilities: ["email"] });
    const shared = vi.spyOn(providers.get("email")!, "revoke");
    const slow = vi
      .spyOn(providers.get("phone")!, "revoke")
      .mockReturnValue(pendingBinding().promise);
    const wallet = provider("wallet");
    const failed = vi.spyOn(wallet, "revoke").mockRejectedValue(new Error("cleanup error"));
    providers.register(wallet);
    const error = new Error("write failed");
    const save = vi.spyOn(store, "save").mockImplementation(() => {
      throw error;
    });
    const issued = cp.issue({ ...request, capabilities: ["email", "phone", "wallet", "auth"] });
    const rejected = assert.rejects(issued, (cause) => cause === error);
    await vi.advanceTimersByTimeAsync(10);
    await rejected;
    assert.equal(slow.mock.calls.length, 1);
    assert.equal(failed.mock.calls.length, 1);
    assert.equal(shared.mock.calls.length, 0);
    assert.equal(save.mock.calls.length, 1);
  });

  it.each([true, false])(
    "discards only new resources when replacement publication fails (swap: %s)",
    async (swap) => {
      const { cp, providers, store } = setup();
      const { record } = await cp.issue(request);
      const old = vi.spyOn(providers.get("email")!, "revoke");
      const phone = vi.spyOn(providers.get("phone")!, "revoke");
      const email = provider("email", "new");
      const next = vi.spyOn(email, "revoke");
      if (swap) providers.replace(email);
      const wallet = provider("wallet");
      const added = vi.spyOn(wallet, "revoke");
      providers.register(wallet);
      const pending = cp.reissue(record.mapaeId, {
        ...actor,
        replaceCapabilities: ["email", "phone", "wallet"],
      });
      store.fail = true;
      await assert.rejects(pending, /Storage unavailable/);
      assert.equal(added.mock.calls.length, 1);
      assert.equal(added.mock.calls[0][2], "binding");
      assert.equal(next.mock.calls.length, swap ? 1 : 0);
      assert.equal(old.mock.calls.length, 0);
      assert.equal(phone.mock.calls.length, 0);
      assert.deepEqual(store.state?.records[0].capabilities, record.capabilities);
    },
  );

  it("retains a previously bound resource after a failed suspension and resume", async () => {
    const { cp, providers, store } = setup();
    const { record } = await cp.issue(request);
    const email = providers.get("email")!;
    vi.spyOn(email, "suspend").mockRejectedValue(new Error("suspend failed"));
    await cp.suspend(record.mapaeId, actor);
    cp.resume(record.mapaeId, actor);
    const cleanup = vi.spyOn(email, "revoke");
    const pending = cp.reissue(record.mapaeId, replace);
    store.fail = true;
    await assert.rejects(pending, /Storage unavailable/);
    assert.equal(cleanup.mock.calls.length, 0);
  });

  it("releases a late wallet after the store has failed without writing another snapshot", async () => {
    vi.useFakeTimers();
    const { cp, providers, store } = setup(provider("email"), 10);
    const wallet = provider("wallet");
    const gate = pendingBinding();
    const cleanup = vi.spyOn(wallet, "revoke");
    providers.register({ ...wallet, provision: () => gate.promise });
    const save = vi.spyOn(store, "save");
    store.fail = true;
    const rejected = assert.rejects(
      cp.issue({ ...request, capabilities: ["wallet"] }),
      /Storage unavailable/,
    );
    await vi.advanceTimersByTimeAsync(10);
    await rejected;
    assert.equal(cleanup.mock.calls.length, 0);
    providers.replace(provider("wallet"));
    gate.resolve({
      kind: "wallet",
      providerId: "wallet",
      externalRef: "late",
      status: "active",
      updatedAt: new Date().toISOString(),
    });
    await vi.advanceTimersByTimeAsync(0);
    assert.equal(cleanup.mock.calls.length, 1);
    assert.equal(cleanup.mock.calls[0][2], "binding");
    assert.equal(save.mock.calls.length, 1);
  });

  it("keeps the saved replacement when writing the cleanup audit fails", async () => {
    const { cp, providers, store } = setup();
    const { record } = await cp.issue(request);
    const email = provider("email", "new");
    const next = vi.spyOn(email, "revoke");
    vi.spyOn(providers.get("email")!, "revoke").mockImplementation(async (_, binding) => {
      store.fail = true;
      return { ...binding, status: "revoked" };
    });
    providers.replace(email);
    await assert.rejects(cp.reissue(record.mapaeId, replace), /Storage unavailable/);
    assert.equal(store.state?.records[0].capabilities.email?.providerId, "new");
    assert.equal(next.mock.calls.length, 0);
  });
});

describe("provider deadlines", () => {
  it("bounds provisioning by default, keeps other results and cleans a late allocation once", async () => {
    vi.useFakeTimers();
    const email = provider("email");
    const gate = pendingBinding();
    const cleanup = vi.spyOn(email, "revoke");
    const { cp } = setup({ ...email, provision: () => gate.promise });
    let completed = false;
    const pending = cp.issue(request).then((result) => {
      completed = true;
      return result;
    });
    await vi.advanceTimersByTimeAsync(9999);
    assert.equal(completed, false);
    await vi.advanceTimersByTimeAsync(1);
    assert.equal(completed, true);
    const { record, partialFailures } = await pending;
    assert.equal(record.capabilities.phone?.status, "active");
    assert.match(partialFailures[0].error, /timed out/i);
    const late = await email.provision({ identity: record.identity, mapaeId: record.mapaeId });
    gate.resolve(late);
    await vi.advanceTimersByTimeAsync(0);
    assert.deepEqual(cleanup.mock.calls, [[record.mapaeId, late, "binding"]]);
  });

  it("retains the current resource after a slow replacement and bounds cleanup of a replaced resource", async () => {
    vi.useFakeTimers();
    const email = provider("email");
    const gate = pendingBinding();
    const cleanup = vi.fn<CapabilityProvider["revoke"]>(
      () => new Promise<CapabilityBinding>(() => {}),
    );
    const { cp, providers } = setup({ ...email, revoke: cleanup }, 20);
    const { record } = await cp.issue(request);
    providers.replace({ ...email, provision: () => gate.promise, revoke: cleanup });
    const slow = cp.reissue(record.mapaeId, replace);
    await vi.advanceTimersByTimeAsync(20);
    assert.equal(cp.getMapae(record.mapaeId)?.status, "active");
    assert.deepEqual((await slow).record.capabilities.email, record.capabilities.email);
    gate.resolve(record.capabilities.email!);
    await vi.advanceTimersByTimeAsync(0);
    assert.equal(cleanup.mock.calls.length, 0);
    providers.replace(provider("email", "new"));
    const swapped = cp.reissue(record.mapaeId, replace);
    await vi.advanceTimersByTimeAsync(20);
    assert.equal((await swapped).record.capabilities.email?.providerId, "new");
    assert.equal(cleanup.mock.calls.length, 1);
    assert.equal(cp.getAuditLog(record.mapaeId).at(-2)?.action, "capability.failed");
  });

  it("does not clean a late resource already in use by another active Mapae", async () => {
    vi.useFakeTimers();
    const email = provider("email");
    const cleanup = vi.spyOn(email, "revoke");
    const gate = pendingBinding();
    const { cp, providers } = setup(email, 20);
    const active = await cp.issue(request);
    providers.replace({ ...email, provision: () => gate.promise });
    const slow = cp.issue(request);
    await vi.advanceTimersByTimeAsync(20);
    assert.equal((await slow).partialFailures.length, 1);
    gate.resolve(active.record.capabilities.email!);
    await vi.advanceTimersByTimeAsync(0);
    assert.equal(cleanup.mock.calls.length, 0);
  });

  it("persists the definitive late failure for the next retry after a timed out retry", async () => {
    vi.useFakeTimers();
    const gate = pendingBinding();
    const email = provider("email");
    const revoke = vi
      .fn<CapabilityProvider["revoke"]>()
      .mockRejectedValueOnce(new Error("first failure"))
      .mockImplementationOnce(async () => {
        await gate.promise;
        throw new Error("remote confirmed, local cleanup failed");
      })
      .mockImplementation(email.revoke);
    const { cp, restart } = setup({ ...email, revoke }, 10);
    const { record } = await cp.issue(request);
    await cp.revoke(record.mapaeId, actor);
    const pending = cp.retryFailedRevocations(record.mapaeId, actor);
    await vi.advanceTimersByTimeAsync(10);
    assert.match((await pending).fanOut[0].error!, /timed out/i);
    gate.resolve(record.capabilities.email!);
    await vi.advanceTimersByTimeAsync(0);
    const retry = await restart().retryFailedRevocations(record.mapaeId, actor);
    assert.equal(revoke.mock.calls[2][1].error, "remote confirmed, local cleanup failed");
    assert.equal(retry.fanOut[0].binding.error, undefined);
  });

  it("bounds suspend, revoke and retry, deduplicating a timed-out remote call until settlement", async () => {
    vi.useFakeTimers();
    const gate = pendingBinding();
    const revoke = vi.fn<CapabilityProvider["revoke"]>(() => gate.promise);
    const { cp, restart } = setup(
      { ...provider("email"), suspend: () => gate.promise, revoke },
      10,
    );
    const { record } = await cp.issue(request);
    const { mapaeId } = record;
    const suspended = cp.suspend(mapaeId, actor);
    await vi.advanceTimersByTimeAsync(10);
    assert.equal(cp.getMapae(mapaeId)?.capabilities.email?.status, "failed");
    assert.equal((await suspended).record.capabilities.phone?.status, "suspended");
    const revoked = cp.revoke(mapaeId, actor);
    await assert.rejects(cp.retryFailedRevocations(mapaeId, actor), InvalidTransitionError);
    await vi.advanceTimersByTimeAsync(10);
    assert.equal((await revoked).record.capabilities.phone?.status, "revoked");
    const retry = cp.retryFailedRevocations(mapaeId, actor);
    await vi.advanceTimersByTimeAsync(10);
    assert.equal((await retry).fanOut[0].ok, false);
    assert.equal(revoke.mock.calls.length, 1);
    gate.resolve({ ...record.capabilities.email!, status: "revoked" });
    await vi.advanceTimersByTimeAsync(0);
    assert.deepEqual((await restart().retryFailedRevocations(mapaeId, actor)).fanOut, []);
  });
});
