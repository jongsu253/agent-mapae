import { describe, it } from "vitest";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign as signBytes, type KeyObject } from "node:crypto";
import {
  MAPAE_PEER_PROOF_CONTEXT,
  MapaeControlPlane,
  buildAgentSignaturePayload,
  createMapaePeerProof,
  createMapaePeerVerifier,
  formatAgentPublicKey,
  verifyMapaeToken,
  type MapaeProofSigner,
  type MapaeTokenClaims,
} from "./index.js";

const NOW = new Date("2026-01-01T00:00:00Z");

function signerFor(privateKey: KeyObject): MapaeProofSigner {
  return (context, data) => ({
    signature: signBytes(null, buildAgentSignaturePayload(context, data), privateKey).toString(
      "base64url",
    ),
  });
}

async function setup(options: { bound?: boolean } = {}) {
  const cp = new MapaeControlPlane({ issuer: "https://mapae.test", clock: () => NOW });
  const agentKey = generateKeyPairSync("ed25519");
  const issued = await cp.issue({
    name: "Alpha",
    sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
    actorId: "usr_1",
    publicKey: options.bound === false ? undefined : formatAgentPublicKey(agentKey.publicKey),
  });
  const verified = await verifyMapaeToken(issued.token, { jwks: cp.getJwks(), now: NOW });
  assert.equal(verified.valid, true);
  const claims = (verified as { claims: MapaeTokenClaims }).claims;
  let nowMs = NOW.getTime();
  const verifier = createMapaePeerVerifier({
    audience: "agt_verifier",
    now: () => new Date(nowMs),
  });
  return {
    cp,
    token: issued.token,
    claims,
    sign: signerFor(agentKey.privateKey),
    verifier,
    advance: (seconds: number) => {
      nowMs += seconds * 1000;
    },
  };
}

describe("Mapae peer proof", () => {
  it("accepts the owner's answer to a challenge once", async () => {
    const t = await setup();
    const opened = t.verifier.challenge();
    assert.equal(opened.audience, "agt_verifier");
    const proof = await createMapaePeerProof({
      token: t.token,
      audience: opened.audience,
      challenge: opened.challenge,
      sign: t.sign,
    });

    const first = t.verifier.verify({ token: t.token, claims: t.claims, proof });
    assert.equal(first.valid, true);
    assert.equal((first as { proof: { aud: string } }).proof.aud, "agt_verifier");

    const again = t.verifier.verify({ token: t.token, claims: t.claims, proof });
    assert.deepEqual(
      { valid: again.valid, reason: (again as { reason?: string }).reason },
      { valid: false, reason: "unknown_challenge" },
    );
  });

  it("refuses a key-bound Mapae shown without a proof", async () => {
    const t = await setup();
    t.verifier.challenge();
    const result = t.verifier.verify({ token: t.token, claims: t.claims, proof: undefined });
    assert.equal((result as { reason?: string }).reason, "proof_required");
  });

  it("refuses a proof by a key other than the bound one", async () => {
    const t = await setup();
    const opened = t.verifier.challenge();
    const other = generateKeyPairSync("ed25519");
    const proof = await createMapaePeerProof({
      token: t.token,
      audience: opened.audience,
      challenge: opened.challenge,
      sign: signerFor(other.privateKey),
    });
    const result = t.verifier.verify({ token: t.token, claims: t.claims, proof });
    assert.equal((result as { reason?: string }).reason, "invalid_proof");
  });

  it("refuses a proof the owner made for another verifier, even on this verifier's challenge", async () => {
    const t = await setup();
    const opened = t.verifier.challenge();
    // A middleman passes this verifier's challenge on, and the owner names the middleman.
    const proof = await createMapaePeerProof({
      token: t.token,
      audience: "agt_middleman",
      challenge: opened.challenge,
      sign: t.sign,
    });
    const result = t.verifier.verify({ token: t.token, claims: t.claims, proof });
    assert.equal((result as { reason?: string }).reason, "proof_mismatch");

    // The challenge stays open: a failed proof does not consume it.
    const good = await createMapaePeerProof({
      token: t.token,
      audience: opened.audience,
      challenge: opened.challenge,
      sign: t.sign,
    });
    assert.equal(t.verifier.verify({ token: t.token, claims: t.claims, proof: good }).valid, true);
  });

  it("refuses a proof made for another token", async () => {
    const t = await setup();
    const other = await setup();
    const opened = t.verifier.challenge();
    const proof = await createMapaePeerProof({
      token: other.token,
      audience: opened.audience,
      challenge: opened.challenge,
      sign: t.sign,
    });
    const result = t.verifier.verify({ token: t.token, claims: t.claims, proof });
    assert.equal((result as { reason?: string }).reason, "proof_mismatch");
  });

  it("refuses a challenge it never issued, and one that expired", async () => {
    const t = await setup();
    const foreign = createMapaePeerVerifier({ audience: "agt_verifier" }).challenge();
    const proof = await createMapaePeerProof({
      token: t.token,
      audience: "agt_verifier",
      challenge: foreign.challenge,
      sign: t.sign,
    });
    assert.equal(
      (t.verifier.verify({ token: t.token, claims: t.claims, proof }) as { reason?: string })
        .reason,
      "unknown_challenge",
    );

    const opened = t.verifier.challenge();
    const late = await createMapaePeerProof({
      token: t.token,
      audience: opened.audience,
      challenge: opened.challenge,
      sign: t.sign,
    });
    t.advance(121);
    assert.equal(
      (t.verifier.verify({ token: t.token, claims: t.claims, proof: late }) as { reason?: string })
        .reason,
      "unknown_challenge",
    );
  });

  it("refuses a signature made for another purpose", async () => {
    const t = await setup();
    const opened = t.verifier.challenge();
    const proof = await createMapaePeerProof({
      token: t.token,
      audience: opened.audience,
      challenge: opened.challenge,
      sign: (_context, data) => t.sign("http-request", data),
    });
    assert.equal(
      (t.verifier.verify({ token: t.token, claims: t.claims, proof }) as { reason?: string })
        .reason,
      "invalid_proof",
    );
    assert.equal(MAPAE_PEER_PROOF_CONTEXT, "peer-identity");
  });

  it("refuses malformed proofs", async () => {
    const t = await setup();
    for (const proof of ["", "abc", "a.b.c", "!!.??", `${"a".repeat(9000)}.b`]) {
      const result = t.verifier.verify({ token: t.token, claims: t.claims, proof });
      assert.equal(result.valid, false, proof.slice(0, 10));
    }
  });

  it("passes a keyless Mapae unless a bound key is required", async () => {
    const t = await setup({ bound: false });
    assert.deepEqual(t.verifier.verify({ token: t.token, claims: t.claims, proof: undefined }), {
      valid: true,
      proof: null,
    });
    const strict = createMapaePeerVerifier({ audience: "agt_verifier", requireBoundKey: true });
    assert.equal(
      (strict.verify({ token: t.token, claims: t.claims, proof: undefined }) as { reason?: string })
        .reason,
      "key_not_bound",
    );
  });

  it("caps open challenges by dropping the oldest", async () => {
    const t = await setup();
    const verifier = createMapaePeerVerifier({ audience: "agt_verifier", maxPendingChallenges: 2 });
    const first = verifier.challenge();
    verifier.challenge();
    verifier.challenge();
    const proof = await createMapaePeerProof({
      token: t.token,
      audience: first.audience,
      challenge: first.challenge,
      sign: t.sign,
    });
    assert.equal(
      (verifier.verify({ token: t.token, claims: t.claims, proof }) as { reason?: string }).reason,
      "unknown_challenge",
    );
  });

  it("rejects invalid configuration and inputs", async () => {
    assert.throws(() => createMapaePeerVerifier({ audience: "" }), /audience/);
    assert.throws(
      () => createMapaePeerVerifier({ audience: "a", challengeTtlSeconds: Number.NaN }),
      /challengeTtlSeconds/,
    );
    assert.throws(
      () => createMapaePeerVerifier({ audience: "a", maxPendingChallenges: 0 }),
      /maxPendingChallenges/,
    );
    const t = await setup();
    await assert.rejects(
      createMapaePeerProof({ token: t.token, audience: "a", challenge: "short", sign: t.sign }),
      /challenge/,
    );
  });
});
