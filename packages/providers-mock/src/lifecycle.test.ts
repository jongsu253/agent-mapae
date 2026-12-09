import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  InvalidTransitionError,
  MapaeControlPlane,
  isMapaeUsable,
  summarizeCapabilities,
  verifyMapaeToken,
} from "@agent-mapae/core";
import { createMockEmailProvider, createMockProviderRegistry } from "./index.js";

describe("agent-mapae end-to-end lifecycle with mock providers", () => {
  it("runs issue, offline JWKS verify, provider swap reissue, key rotation, and kill-switch revoke", async () => {
    const registry = createMockProviderRegistry({
      wallet: { failOn: ["revoke"] },
    });
    const cp = new MapaeControlPlane({
      issuer: "https://mapae.example.org",
      providers: registry,
    });

    // 1. Issue across all 5 capabilities
    const issued = await cp.issue({
      name: "Zero",
      sponsor: {
        organizationId: "org_acme",
        sponsorId: "usr_alice",
        domain: "acme.example",
      },
      actorId: "usr_alice",
      capabilities: ["email", "phone", "auth", "wallet", "verification"],
      capabilityConfigs: {
        wallet: { budgetUsd: 250 },
      },
    });

    assert.equal(issued.partialFailures.length, 0);
    assert.equal(isMapaeUsable(issued.record), true);
    assert.equal(issued.record.capabilities.email?.externalRef, "zero@agents.acme.example");
    assert.equal(issued.record.capabilities.wallet?.metadata?.budgetUsd, 250);
    assert.deepEqual(summarizeCapabilities(issued.record), {
      total: 5,
      active: 5,
      pending: 0,
      failed: 0,
      suspended: 0,
      revoked: 0,
    });

    // 2. Pure offline verification using only JWKS
    const jwksSnapshot = cp.getJwks();
    const offlineResult = await verifyMapaeToken(issued.token, {
      jwks: jwksSnapshot,
      expectedIssuer: "https://mapae.example.org",
    });
    assert.equal(offlineResult.valid, true);
    if (offlineResult.valid) {
      assert.equal(offlineResult.claims.sub, issued.record.identity.agentId);
      assert.equal(offlineResult.claims.sponsorSnapshot.domain, "acme.example");
    }

    // 3. Swap email provider and reissue without losing agentId or portable address
    registry.replace(createMockEmailProvider({ providerId: "mock-email-v2" }));
    const reissued = await cp.reissue(issued.record.mapaeId, {
      actorId: "usr_alice",
      replaceCapabilities: ["email"],
    });
    assert.equal(reissued.record.identity.agentId, issued.record.identity.agentId);
    assert.equal(reissued.record.version, 2);
    assert.equal(reissued.record.capabilities.email?.providerId, "mock-email-v2");
    assert.equal(reissued.record.capabilities.email?.externalRef, "zero@agents.acme.example");

    // 4. Signing key rotation keeps old token verifiable while new token uses rotated kid
    const rotatedKey = cp.rotateSigningKey("usr_alice");
    const oldTokenCheck = await verifyMapaeToken(reissued.token, { jwks: cp.getJwks() });
    assert.equal(oldTokenCheck.valid, true);

    const reissuedAfterRotation = await cp.reissue(issued.record.mapaeId, {
      actorId: "usr_alice",
    });
    const newTokenCheck = await verifyMapaeToken(reissuedAfterRotation.token, {
      jwks: cp.getJwks(),
    });
    assert.equal(newTokenCheck.valid, true);
    if (newTokenCheck.valid) {
      assert.equal(newTokenCheck.kid, rotatedKey.kid);
    }

    // 5. Kill-switch revoke fan-out handles individual provider failure gracefully
    const revoked = await cp.revoke(issued.record.mapaeId, {
      actorId: "usr_alice",
      reason: "end of mission",
    });
    assert.equal(revoked.record.status, "revoked");
    assert.equal(isMapaeUsable(revoked.record), false);
    assert.equal(revoked.record.capabilities.email?.status, "revoked");
    assert.equal(revoked.record.capabilities.wallet?.status, "failed");

    const postRevokeVerify = await cp.verify(reissuedAfterRotation.token);
    assert.deepEqual(postRevokeVerify, { valid: false, reason: "revoked" });

    await assert.rejects(
      () => cp.reissue(issued.record.mapaeId, { actorId: "usr_alice" }),
      InvalidTransitionError,
    );

    // 6. Audit log captures the full chronological sequence
    const auditActions = cp.getAuditLog(issued.record.mapaeId).map((e) => e.action);
    assert.ok(auditActions.includes("mapae.issued"));
    assert.ok(auditActions.includes("mapae.reissued"));
    assert.ok(auditActions.includes("mapae.revoked"));
    assert.ok(auditActions.includes("capability.failed"));
  });

  it("handles partial failure during issuance without blocking activation", async () => {
    const registry = createMockProviderRegistry({
      phone: { failOn: ["provision"] },
    });
    const cp = new MapaeControlPlane({
      issuer: "https://mapae.example.org",
      providers: registry,
    });

    const issued = await cp.issue({
      name: "PartialAgent",
      sponsor: { organizationId: "org_acme", sponsorId: "usr_alice", domain: "acme.example" },
      actorId: "usr_alice",
      capabilities: ["email", "phone"],
    });

    assert.equal(issued.record.status, "active");
    assert.equal(issued.partialFailures.length, 1);
    assert.equal(issued.partialFailures[0].kind, "phone");
    assert.deepEqual(summarizeCapabilities(issued.record), {
      total: 2,
      active: 1,
      pending: 0,
      failed: 1,
      suspended: 0,
      revoked: 0,
    });
  });
});
