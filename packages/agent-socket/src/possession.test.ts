import { describe, it } from "vitest";
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { MapaeControlPlane } from "@agent-mapae/core";
import {
  buildAgentSignaturePayload,
  formatAgentPublicKey,
  verifyMapaePossession,
} from "./index.js";

async function issue(publicKey?: string) {
  const cp = new MapaeControlPlane({ issuer: "https://mapae.test" });
  const issued = await cp.issue({
    name: "Zero",
    sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
    actorId: "usr_1",
    publicKey,
  });
  const verified = await cp.verify(issued.token);
  assert.ok(verified.valid);
  return verified.claims;
}

describe("verifyMapaePossession", () => {
  it("accepts a challenge signature from the key the issuer bound into the token", async () => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const claims = await issue(formatAgentPublicKey(publicKey));
    const challenge = randomBytes(32);
    const signature = sign(
      null,
      buildAgentSignaturePayload("a2a-peer-auth", challenge),
      privateKey,
    ).toString("base64url");

    assert.equal(
      verifyMapaePossession({ claims, context: "a2a-peer-auth", data: challenge, signature }),
      true,
    );
    // Same signature for another context or another challenge does not verify
    assert.equal(
      verifyMapaePossession({ claims, context: "other", data: challenge, signature }),
      false,
    );
    assert.equal(
      verifyMapaePossession({
        claims,
        context: "a2a-peer-auth",
        data: randomBytes(32),
        signature,
      }),
      false,
    );
  });

  it("rejects a signature from any other key and a token without a bound key", async () => {
    const bound = generateKeyPairSync("ed25519");
    const other = generateKeyPairSync("ed25519");
    const claims = await issue(formatAgentPublicKey(bound.publicKey));
    const challenge = randomBytes(32);
    const payload = buildAgentSignaturePayload("a2a-peer-auth", challenge);
    const forged = sign(null, payload, other.privateKey).toString("base64url");
    assert.equal(
      verifyMapaePossession({
        claims,
        context: "a2a-peer-auth",
        data: challenge,
        signature: forged,
      }),
      false,
    );

    const unbound = await issue();
    const anySig = sign(null, payload, bound.privateKey).toString("base64url");
    assert.equal(
      verifyMapaePossession({
        claims: unbound,
        context: "a2a-peer-auth",
        data: challenge,
        signature: anySig,
      }),
      false,
    );
  });
});
