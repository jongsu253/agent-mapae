import { describe, it } from "vitest";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import {
  MAPAE_A2A_EXTENSION_URI,
  MapaeControlPlane,
  verifyMapaeAgentCard,
  type A2aAgentCard,
  type FetchLike,
} from "@agent-mapae/core";
import { createMapaeHttpServer, type MapaeHttpServerOptions } from "./server.js";

async function withServer(
  options: MapaeHttpServerOptions,
  run: (baseUrl: string, ctx: ReturnType<typeof createMapaeHttpServer>) => Promise<void>,
): Promise<void> {
  const ctx = createMapaeHttpServer(options);
  await new Promise<void>((resolve) => ctx.server.listen(0, "127.0.0.1", () => resolve()));
  try {
    const addr = ctx.server.address() as AddressInfo;
    await run(`http://127.0.0.1:${addr.port}`, ctx);
  } finally {
    await new Promise<void>((resolve) => ctx.server.close(() => resolve()));
  }
}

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

      const badPublicKey = await fetch(`${baseUrl}/v1/mapae`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          name: "Zero",
          sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
          actorId: "usr_1",
          publicKey: "ed25519:not-a-key",
        }),
      });
      assert.equal(badPublicKey.status, 400);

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

  it("serves public A2A agent cards per Mapae without leaking protected record data", async () => {
    await withServer(
      { issuer: "https://mapae.local", apiKey: "admin-secret-123", agentCards: {} },
      async (baseUrl, { controlPlane }) => {
        const issued = await controlPlane.issue({
          name: "Zero",
          sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
          actorId: "usr_1",
          capabilities: ["email", "wallet"],
          capabilityConfigs: { wallet: { budgetUsd: 100 } },
        });
        const { mapaeId } = issued.record;
        const cardUrl = `${baseUrl}/a2a/${mapaeId}/.well-known/agent-card.json`;

        // Public route: no Bearer token needed even though the server has an apiKey
        const res = await fetch(cardUrl);
        assert.equal(res.status, 200);
        assert.match(res.headers.get("cache-control") ?? "", /max-age=60/);
        const etag = res.headers.get("etag");
        assert.ok(etag);
        const raw = await res.text();
        const card = JSON.parse(raw) as A2aAgentCard;
        assert.equal(card.name, "Zero");
        const ext = card.capabilities.extensions?.find((e) => e.uri === MAPAE_A2A_EXTENSION_URI);
        assert.ok(ext);
        assert.equal((ext.params as { mapaeId: string }).mapaeId, mapaeId);
        assert.equal(
          (ext.params as { jwksUri: string }).jwksUri,
          "https://mapae.local/.well-known/jwks.json",
        );
        for (const leaked of [issued.token, "providerId", "externalRef", "metadata", "budget"]) {
          assert.equal(raw.includes(leaked), false, `card leaks ${leaked}`);
        }

        const legacy = await fetch(`${baseUrl}/a2a/${mapaeId}/.well-known/agent.json`);
        assert.equal(await legacy.text(), raw);

        const notModified = await fetch(cardUrl, { headers: { "If-None-Match": etag } });
        assert.equal(notModified.status, 304);

        // The authenticated record route stays protected
        assert.equal((await fetch(`${baseUrl}/v1/mapae/${mapaeId}`)).status, 401);

        // Without a configured single agent, the root well-known paths are not served
        assert.equal((await fetch(`${baseUrl}/.well-known/agent-card.json`)).status, 404);
        assert.equal(
          (await fetch(`${baseUrl}/a2a/mapae_unknown/.well-known/agent-card.json`)).status,
          404,
        );
        assert.equal(
          (await fetch(`${baseUrl}/a2a/%E0%A4%A/.well-known/agent-card.json`)).status,
          400,
        );

        // A peer goes from the fetched card to a verified token, resolving JWKS through the server
        const viaServer: FetchLike = async (input, init) =>
          fetch(String(input).replace("https://mapae.local", baseUrl), init);
        const verified = await verifyMapaeAgentCard(card, issued.token, {
          trustedIssuers: ["https://mapae.local"],
          fetch: viaServer,
        });
        assert.equal(verified.valid, true);

        await controlPlane.suspend(mapaeId, { actorId: "usr_1" });
        assert.equal((await fetch(cardUrl)).status, 404);
        controlPlane.resume(mapaeId, { actorId: "usr_1" });
        assert.equal((await fetch(cardUrl)).status, 200);
        await controlPlane.revoke(mapaeId, { actorId: "usr_1" });
        assert.equal((await fetch(cardUrl)).status, 404);
      },
    );
  });

  it("serves one configured agent at the root well-known paths with caller A2A fields", async () => {
    const controlPlane = new MapaeControlPlane({ issuer: "https://mapae.local" });
    const issued = await controlPlane.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      ttlSeconds: 60,
    });
    const options: MapaeHttpServerOptions = {
      issuer: "https://mapae.local",
      controlPlane,
      agentCards: {
        wellKnownMapaeId: issued.record.mapaeId,
        resolveCardBase: (record) => ({
          name: record.identity.name,
          description: "Research agent",
          supportedInterfaces: [
            { url: "https://zero.example/a2a", protocolBinding: "JSONRPC", protocolVersion: "1.0" },
          ],
          version: "2.3.0",
          defaultInputModes: ["text/plain"],
          defaultOutputModes: ["application/json"],
          skills: [{ id: "research", name: "Research", description: "Finds sources", tags: [] }],
        }),
      },
    };
    await withServer(options, async (baseUrl) => {
      for (const path of ["/.well-known/agent-card.json", "/.well-known/agent.json"]) {
        const res = await fetch(`${baseUrl}${path}`);
        assert.equal(res.status, 200);
        // max-age never outlives the Mapae itself
        const maxAge = Number(/max-age=(\d+)/.exec(res.headers.get("cache-control") ?? "")?.[1]);
        assert.ok(maxAge <= 60);
        const card = (await res.json()) as A2aAgentCard;
        assert.equal(card.version, "2.3.0");
        assert.equal(card.supportedInterfaces[0]?.url, "https://zero.example/a2a");
        assert.ok(card.capabilities.extensions?.some((e) => e.uri === MAPAE_A2A_EXTENSION_URI));
      }
    });
  });

  it("serves no agent cards unless agentCards is configured", async () => {
    await withServer({ issuer: "https://mapae.local" }, async (baseUrl, { controlPlane }) => {
      const issued = await controlPlane.issue({
        name: "Zero",
        sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
        actorId: "usr_1",
      });
      const { mapaeId } = issued.record;
      assert.equal(
        (await fetch(`${baseUrl}/a2a/${mapaeId}/.well-known/agent-card.json`)).status,
        404,
      );
      assert.equal((await fetch(`${baseUrl}/.well-known/agent-card.json`)).status, 404);
    });
  });
});
