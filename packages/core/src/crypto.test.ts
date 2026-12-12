import { describe, it } from "vitest";
import assert from "node:assert/strict";
import {
  MapaeControlPlane,
  exportJwks,
  generateSigningKeyPair,
  signMapaeToken,
  verifyMapaeToken,
  type MapaeTokenClaims,
} from "./index.js";

function makeClaims(nowSeconds: number, ttlSeconds: number = 3600): MapaeTokenClaims {
  return {
    iss: "https://mapae.example.com",
    sub: "agt_001",
    jti: "mapae_001",
    ver: 1,
    iat: nowSeconds,
    exp: nowSeconds + ttlSeconds,
    name: "Zero",
    sponsorSnapshot: {
      organizationId: "org_001",
      sponsorId: "usr_001",
      domain: "example.com",
    },
    capabilitiesSnapshot: {},
  };
}

describe("Ed25519 signing and offline JWKS verification", () => {
  it("verifies a valid token offline via JWKS", async () => {
    const key = generateSigningKeyPair("kid_1", new Date("2026-12-09T00:00:00Z"));
    const jwks = exportJwks([key]);
    const now = new Date("2026-12-09T00:10:00Z");
    const claims = makeClaims(Math.floor(now.getTime() / 1000));

    const token = signMapaeToken(claims, key);
    const result = await verifyMapaeToken(token, {
      jwks,
      expectedIssuer: "https://mapae.example.com",
      now,
    });

    assert.equal(result.valid, true);
    if (result.valid) {
      assert.equal(result.kid, "kid_1");
      assert.equal(result.claims.sub, "agt_001");
      assert.equal(result.claims.jti, "mapae_001");
    }
  });

  it("rejects malformed tokens, tampered payloads, and tampered signatures", async () => {
    const key = generateSigningKeyPair("kid_1");
    const jwks = exportJwks([key]);
    const now = new Date();
    const token = signMapaeToken(makeClaims(Math.floor(now.getTime() / 1000)), key);

    const malformed = await verifyMapaeToken("not-a-jws", { jwks, now });
    assert.deepEqual(malformed, {
      valid: false,
      reason: "malformed",
      detail: "Token must have 3 JWS segments",
    });

    const [h, p, s] = token.split(".");
    const tamperedPayload = Buffer.from(
      JSON.stringify({ ...makeClaims(Math.floor(now.getTime() / 1000)), sub: "agt_evil" }),
    ).toString("base64url");
    const tamperedRes = await verifyMapaeToken(`${h}.${tamperedPayload}.${s}`, { jwks, now });
    assert.deepEqual(tamperedRes, { valid: false, reason: "invalid_signature" });

    const flippedSig = `${s.startsWith("A") ? "B" : "A"}${s.slice(1)}`;
    const badSigRes = await verifyMapaeToken(`${h}.${p}.${flippedSig}`, { jwks, now });
    assert.deepEqual(badSigRes, { valid: false, reason: "invalid_signature" });
  });

  it.each([
    { header: null, reason: "malformed" },
    { header: { typ: { toString: null } }, reason: "malformed" },
    { header: { typ: "mapae+jwt", alg: { toString: null } }, reason: "unsupported_alg" },
  ])("rejects invalid JSON header $header without throwing", async ({ header, reason }) => {
    const encodedHeader = Buffer.from(JSON.stringify(header)).toString("base64url");
    const payload = Buffer.from(JSON.stringify(makeClaims(0))).toString("base64url");
    const result = await verifyMapaeToken(`${encodedHeader}.${payload}.sig`, {
      jwks: { keys: [] },
    });

    assert.equal(result.valid, false);
    assert.equal(result.reason, reason);
  });

  it("rejects unknown kid, expired token, issuer mismatch, and revoked token", async () => {
    const key1 = generateSigningKeyPair("kid_1");
    const key2 = generateSigningKeyPair("kid_2");
    const now = new Date("2026-12-09T01:00:00Z");
    const nowSec = Math.floor(now.getTime() / 1000);
    const token = signMapaeToken(makeClaims(nowSec, 60), key1);

    const unknownKid = await verifyMapaeToken(token, { jwks: exportJwks([key2]), now });
    assert.equal(unknownKid.valid, false);
    if (!unknownKid.valid) assert.equal(unknownKid.reason, "unknown_kid");

    const expired = await verifyMapaeToken(token, {
      jwks: exportJwks([key1]),
      now: new Date("2026-12-09T01:02:00Z"),
    });
    assert.deepEqual(expired, { valid: false, reason: "expired" });

    const wrongIssuer = await verifyMapaeToken(token, {
      jwks: exportJwks([key1]),
      expectedIssuer: "https://other.example.com",
      now,
    });
    assert.equal(wrongIssuer.valid, false);
    if (!wrongIssuer.valid) assert.equal(wrongIssuer.reason, "issuer_mismatch");

    const revoked = await verifyMapaeToken(token, {
      jwks: exportJwks([key1]),
      now,
      isRevoked: async (id) => id === "mapae_001",
    });
    assert.deepEqual(revoked, { valid: false, reason: "revoked" });
  });

  it("supports key rotation grace period when old key stays in JWKS", async () => {
    const key1 = generateSigningKeyPair("kid_1");
    const key2 = generateSigningKeyPair("kid_2");
    const jwks = exportJwks([key1, key2]);
    const now = new Date();
    const tokenFromOldKey = signMapaeToken(makeClaims(Math.floor(now.getTime() / 1000)), key1);

    const result = await verifyMapaeToken(tokenFromOldKey, { jwks, now });
    assert.equal(result.valid, true);
  });
});

describe("ML-DSA-65 post-quantum signing and crypto agility", () => {
  it("generates AKP JWK, signs, verifies offline, and rejects tampered signatures", async () => {
    const pqcKey = generateSigningKeyPair(
      "kid_pqc_1",
      new Date("2026-12-09T00:00:00Z"),
      "ML-DSA-65",
    );
    assert.equal(pqcKey.alg, "ML-DSA-65");
    assert.equal(pqcKey.publicJwk.kty, "AKP");
    assert.equal(pqcKey.publicJwk.alg, "ML-DSA-65");

    const jwks = exportJwks([pqcKey]);
    const now = new Date("2026-12-09T00:05:00Z");
    const token = signMapaeToken(makeClaims(Math.floor(now.getTime() / 1000)), pqcKey);

    const verified = await verifyMapaeToken(token, {
      jwks,
      expectedIssuer: "https://mapae.example.com",
      now,
    });
    assert.equal(verified.valid, true);
    if (verified.valid) {
      assert.equal(verified.kid, "kid_pqc_1");
    }

    const [h, p, s] = token.split(".");
    const flippedSig = `${s.startsWith("A") ? "B" : "A"}${s.slice(1)}`;
    const tampered = await verifyMapaeToken(`${h}.${p}.${flippedSig}`, { jwks, now });
    assert.deepEqual(tampered, { valid: false, reason: "invalid_signature" });
  });

  it("rejects algorithm confusion between EdDSA header and ML-DSA-65 JWK", async () => {
    const pqcKey = generateSigningKeyPair("kid_pqc_1", new Date(), "ML-DSA-65");
    const edKey = generateSigningKeyPair("kid_pqc_1", new Date(), "EdDSA");
    const now = new Date();
    const edTokenWithSameKid = signMapaeToken(makeClaims(Math.floor(now.getTime() / 1000)), edKey);

    const result = await verifyMapaeToken(edTokenWithSameKid, {
      jwks: exportJwks([pqcKey]),
      now,
    });
    assert.equal(result.valid, false);
    if (!result.valid) {
      assert.equal(result.reason, "unsupported_alg");
    }
  });

  it("supports live EdDSA to ML-DSA-65 key rotation in MapaeControlPlane", async () => {
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test" });
    const issued = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
    });

    const pqcKey = cp.rotateSigningKey("usr_1", "ML-DSA-65");
    assert.equal(pqcKey.alg, "ML-DSA-65");

    const oldCheck = await cp.verify(issued.token);
    assert.equal(oldCheck.valid, true);

    const reissued = await cp.reissue(issued.record.mapaeId, { actorId: "usr_1" });
    const newCheck = await cp.verify(reissued.token);
    assert.equal(newCheck.valid, true);
    if (newCheck.valid) {
      assert.equal(newCheck.kid, pqcKey.kid);
    }
  });

  it("rejects wrong typ header and malformed JWK shapes", async () => {
    const key = generateSigningKeyPair("kid_1");
    const now = new Date();
    const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: "jwt", kid: "kid_1" })).toString(
      "base64url",
    );
    const payload = Buffer.from(
      JSON.stringify(makeClaims(Math.floor(now.getTime() / 1000))),
    ).toString("base64url");
    const wrongTypToken = `${header}.${payload}.sig`;
    const typRes = await verifyMapaeToken(wrongTypToken, { jwks: exportJwks([key]), now });
    assert.equal(typRes.valid, false);
    if (!typRes.valid) assert.equal(typRes.reason, "malformed");

    const validToken = signMapaeToken(makeClaims(Math.floor(now.getTime() / 1000)), key);
    const malformedJwks = {
      keys: [
        {
          kty: "OKP" as const,
          crv: "Ed25519" as const,
          x: "",
          kid: "kid_1",
          use: "sig" as const,
          alg: "EdDSA" as const,
        },
      ],
    };
    const jwkRes = await verifyMapaeToken(validToken, { jwks: malformedJwks, now });
    assert.equal(jwkRes.valid, false);
    if (!jwkRes.valid) assert.equal(jwkRes.reason, "unsupported_alg");
  });

  it("rejects a token whose cnf claim is not an Ed25519 agent JWK", async () => {
    const key = generateSigningKeyPair("kid_cnf", new Date("2026-12-09T00:00:00Z"));
    const now = new Date("2026-12-09T00:10:00Z");
    const claims = {
      ...makeClaims(Math.floor(now.getTime() / 1000)),
      cnf: { jwk: { kty: "RSA", n: "abc", e: "AQAB" } },
    } as unknown as MapaeTokenClaims;
    const result = await verifyMapaeToken(signMapaeToken(claims, key), {
      jwks: exportJwks([key]),
      now,
    });
    assert.ok(!result.valid);
    assert.equal(result.reason, "malformed");
  });
});
