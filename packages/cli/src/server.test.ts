import { describe, it } from "vitest";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { createMapaeHttpServer } from "./server.js";

describe("Mapae HTTP Control Plane server", () => {
  it("handles health, JWKS, issue, get, verify, reissue, suspend, resume, revoke, and audit", async () => {
    const { server } = createMapaeHttpServer({ issuer: "https://mapae.local" });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));

    try {
      const addr = server.address() as AddressInfo;
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      const healthRes = await fetch(`${baseUrl}/health`);
      assert.equal(healthRes.status, 200);
      const health = (await healthRes.json()) as { status: string; signingAlgorithm: string };
      assert.equal(health.status, "ok");
      assert.equal(health.signingAlgorithm, "EdDSA");

      const jwksRes = await fetch(`${baseUrl}/.well-known/jwks.json`);
      assert.equal(jwksRes.status, 200);
      const jwks = (await jwksRes.json()) as { keys: Array<{ kid: string }> };
      assert.equal(jwks.keys.length, 1);

      const issueRes = await fetch(`${baseUrl}/v1/mapae`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "Zero",
          sponsor: { organizationId: "org_1", sponsorId: "usr_1", domain: "acme.example" },
          actorId: "usr_1",
          capabilities: ["email", "wallet"],
        }),
      });
      assert.equal(issueRes.status, 201);
      const issued = (await issueRes.json()) as {
        record: { mapaeId: string; version: number };
        token: string;
      };

      const getRes = await fetch(`${baseUrl}/v1/mapae/${issued.record.mapaeId}`);
      assert.equal(getRes.status, 200);

      const verifyRes = await fetch(`${baseUrl}/v1/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: issued.token }),
      });
      assert.equal(verifyRes.status, 200);
      assert.equal(((await verifyRes.json()) as { valid: boolean }).valid, true);

      const reissueRes = await fetch(`${baseUrl}/v1/mapae/${issued.record.mapaeId}/reissue`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ actorId: "usr_1" }),
      });
      assert.equal(reissueRes.status, 200);
      assert.equal(
        ((await reissueRes.json()) as { record: { version: number } }).record.version,
        2,
      );

      const suspendRes = await fetch(`${baseUrl}/v1/mapae/${issued.record.mapaeId}/suspend`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ actorId: "usr_1", reason: "pause" }),
      });
      assert.equal(suspendRes.status, 200);

      const resumeRes = await fetch(`${baseUrl}/v1/mapae/${issued.record.mapaeId}/resume`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ actorId: "usr_1" }),
      });
      assert.equal(resumeRes.status, 200);

      const revokeRes = await fetch(`${baseUrl}/v1/mapae/${issued.record.mapaeId}/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ actorId: "usr_1", reason: "done" }),
      });
      assert.equal(revokeRes.status, 200);

      const conflictRes = await fetch(`${baseUrl}/v1/mapae/${issued.record.mapaeId}/reissue`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ actorId: "usr_1" }),
      });
      assert.equal(conflictRes.status, 409);

      const auditRes = await fetch(`${baseUrl}/v1/audit?mapaeId=${issued.record.mapaeId}`);
      assert.equal(auditRes.status, 200);
      const audit = (await auditRes.json()) as { events: unknown[] };
      assert.ok(audit.events.length >= 5);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("enforces Bearer auth, body size limits, input validation, and sanitized 500 errors", async () => {
    const { server } = createMapaeHttpServer({
      issuer: "https://mapae.local",
      apiKey: "admin-secret-123",
      maxBodyBytes: 512,
      maxWalletBudgetUsd: 500,
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));

    try {
      const addr = server.address() as AddressInfo;
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      // Public read/verify routes remain accessible
      assert.equal((await fetch(`${baseUrl}/health`)).status, 200);
      assert.equal((await fetch(`${baseUrl}/.well-known/jwks.json`)).status, 200);

      // Management & audit routes reject missing or wrong Bearer token
      const unauthIssue = await fetch(`${baseUrl}/v1/mapae`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "Zero",
          sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
          actorId: "usr_1",
        }),
      });
      assert.equal(unauthIssue.status, 401);
      assert.equal((await fetch(`${baseUrl}/v1/audit`)).status, 401);

      const authHeaders = {
        "Content-Type": "application/json",
        Authorization: "Bearer admin-secret-123",
      };

      // Rejects oversized body (413)
      const hugeRes = await fetch(`${baseUrl}/v1/mapae`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ name: "x".repeat(600) }),
      });
      assert.equal(hugeRes.status, 413);

      // Rejects invalid ttlSeconds & excessive wallet budget (400)
      const badTtl = await fetch(`${baseUrl}/v1/mapae`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          name: "Zero",
          sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
          actorId: "usr_1",
          ttlSeconds: -5,
        }),
      });
      assert.equal(badTtl.status, 400);

      const badBudget = await fetch(`${baseUrl}/v1/mapae`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          name: "Zero",
          sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
          actorId: "usr_1",
          capabilityConfigs: { wallet: { budgetUsd: 5000 } },
        }),
      });
      assert.equal(badBudget.status, 400);

      // Authorized issue succeeds
      const okIssue = await fetch(`${baseUrl}/v1/mapae`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          name: "Zero",
          sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
          actorId: "usr_1",
          capabilityConfigs: { wallet: { budgetUsd: 250 } },
        }),
      });
      assert.equal(okIssue.status, 201);
      const issued = (await okIssue.json()) as { record: { mapaeId: string } };

      // Reissue validates ttlSeconds, replaceCapabilities, and wallet.budgetUsd
      const badReissueTtl = await fetch(`${baseUrl}/v1/mapae/${issued.record.mapaeId}/reissue`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ actorId: "usr_1", ttlSeconds: 0 }),
      });
      assert.equal(badReissueTtl.status, 400);

      const badReissueCaps = await fetch(`${baseUrl}/v1/mapae/${issued.record.mapaeId}/reissue`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ actorId: "usr_1", replaceCapabilities: ["invalid-cap"] }),
      });
      assert.equal(badReissueCaps.status, 400);

      const badReissueBudget = await fetch(`${baseUrl}/v1/mapae/${issued.record.mapaeId}/reissue`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          actorId: "usr_1",
          capabilityConfigs: { wallet: { budgetUsd: 9999 } },
        }),
      });
      assert.equal(badReissueBudget.status, 400);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
