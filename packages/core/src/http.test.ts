import { describe, it } from "vitest";
import assert from "node:assert/strict";
import {
  MapaeControlPlane,
  createMapaeFetch,
  createMemoryReplayStore,
  extractMapaeToken,
  verifyMapaeRequest,
  type FetchLike,
} from "./index.js";

function baseOptions() {
  return { origin: "https://peer.example.com", replayStore: createMemoryReplayStore() };
}

describe("createMapaeFetch and verifyMapaeRequest", () => {
  it("attaches Authorization: Mapae <token> without mutating caller headers", async () => {
    let capturedAuth: string | null = null;
    const mockFetch: FetchLike = async (_input, init) => {
      capturedAuth = new Headers(init?.headers).get("authorization");
      return new Response("ok", { status: 200 });
    };

    const originalHeaders = { "x-custom": "1" };
    const mapaeFetch = createMapaeFetch({
      getToken: () => "tok_123",
      fetch: mockFetch,
    });

    await mapaeFetch("https://api.example.com/resource", { headers: originalHeaders });
    assert.equal(capturedAuth, "Mapae tok_123");
    assert.equal("Authorization" in originalHeaders, false);
  });

  it("verifies EdDSA and ML-DSA-65 requests offline and handles missing/invalid/revoked tokens", async () => {
    for (const signingAlgorithm of ["EdDSA", "ML-DSA-65"] as const) {
      const cp = new MapaeControlPlane({
        issuer: "https://mapae.test",
        signingAlgorithm,
      });
      const issued = await cp.issue({
        name: "Zero",
        sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
        actorId: "usr_1",
      });

      let observedHeaders: Headers | undefined;
      const mockFetch: FetchLike = async (_input, init) => {
        observedHeaders = new Headers(init?.headers);
        return new Response("ok", { status: 200 });
      };

      const mapaeFetch = createMapaeFetch({
        getToken: () => issued.token,
        fetch: mockFetch,
      });
      await mapaeFetch("https://peer.example.com");

      const okRes = await verifyMapaeRequest(
        { method: "GET", url: "/", headers: observedHeaders! },
        { ...baseOptions(), jwks: cp.getJwks(), expectedIssuer: "https://mapae.test" },
      );
      assert.equal(okRes.valid, true);

      const revokedRes = await verifyMapaeRequest(
        { method: "GET", url: "/", headers: { authorization: `mapae ${issued.token}` } },
        { ...baseOptions(), jwks: cp.getJwks(), isRevoked: () => true },
      );
      assert.deepEqual(revokedRes, { valid: false, reason: "revoked" });
    }

    assert.equal(extractMapaeToken({ authorization: "Bearer abc" }), undefined);
    const missing = await verifyMapaeRequest(
      { method: "GET", url: "/", headers: {} },
      { ...baseOptions(), jwks: { keys: [] } },
    );
    assert.equal(missing.valid, false);
    if (!missing.valid) {
      assert.equal(missing.reason, "missing_token");
    }

    const tampered = await verifyMapaeRequest(
      { method: "GET", url: "/", headers: { Authorization: "Mapae a.b.c" } },
      { ...baseOptions(), jwks: { keys: [] } },
    );
    assert.equal(tampered.valid, false);
    if (!tampered.valid) {
      assert.equal(tampered.reason, "malformed");
    }
  });

  it("preserves existing Request headers and enforces allowedOrigins when configured", async () => {
    let observedHeaders: Headers | undefined;
    const mockFetch: FetchLike = async (_input, init) => {
      observedHeaders = new Headers(init?.headers);
      return new Response("ok", { status: 200 });
    };

    const mapaeFetch = createMapaeFetch({
      getToken: () => "tok_req",
      allowedOrigins: ["https://api.example.com"],
      fetch: mockFetch,
    });

    const req = new Request("https://api.example.com/items", {
      headers: { "x-request-header": "keep-me" },
    });
    await mapaeFetch(req, { headers: { "x-init-header": "also-kept" } });

    assert.equal(observedHeaders?.get("authorization"), "Mapae tok_req");
    assert.equal(observedHeaders?.get("x-request-header"), "keep-me");
    assert.equal(observedHeaders?.get("x-init-header"), "also-kept");

    await assert.rejects(
      () => mapaeFetch("https://untrusted.example.org/steal"),
      /disallowed origin/,
    );
  });
});
