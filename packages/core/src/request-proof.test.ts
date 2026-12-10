import { describe, it } from "vitest";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign as signBytes, type KeyObject } from "node:crypto";
import {
  MAPAE_PROOF_CONTEXT,
  MAPAE_PROOF_HEADER,
  MapaeControlPlane,
  buildAgentSignaturePayload,
  createMapaeFetch,
  createMapaeProof,
  createMemoryReplayStore,
  formatAgentPublicKey,
  mapaeAuthenticateHeader,
  mapaeTokenHash,
  verifyMapaeRequest,
  type FetchLike,
  type MapaeHttpRequest,
  type MapaeProofSigner,
  type VerifyMapaeRequestOptions,
} from "./index.js";

const NOW = new Date("2026-01-01T00:00:00Z");
const ORIGIN = "https://peer.example.com";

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
    name: "Zero",
    sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
    actorId: "usr_1",
    publicKey: options.bound === false ? undefined : formatAgentPublicKey(agentKey.publicKey),
  });
  let nowMs = NOW.getTime();
  const replayStore = createMemoryReplayStore({ now: () => nowMs });
  const verifyOptions = (
    overrides: Partial<VerifyMapaeRequestOptions> = {},
  ): VerifyMapaeRequestOptions => ({
    jwks: cp.getJwks(),
    expectedIssuer: "https://mapae.test",
    origin: ORIGIN,
    replayStore,
    now: new Date(nowMs),
    ...overrides,
  });

  const sent: { url: string; init?: RequestInit }[] = [];
  const mockFetch: FetchLike = async (input, init) => {
    sent.push({ url: String(input), init });
    return new Response("ok");
  };
  const mapaeFetch = createMapaeFetch({
    getToken: () => issued.token,
    sign: signerFor(agentKey.privateKey),
    fetch: mockFetch,
    clock: () => new Date(nowMs),
  });

  /** Sends through createMapaeFetch and returns what the server would see (Node-style path URL). */
  async function send(
    url: string,
    init?: RequestInit,
  ): Promise<MapaeHttpRequest & { headers: Headers }> {
    await mapaeFetch(url, init);
    const last = sent.at(-1)!;
    const parsed = new URL(last.url);
    return {
      method: last.init?.method ?? "GET",
      url: `${parsed.pathname}${parsed.search}`,
      headers: new Headers(last.init?.headers),
    };
  }

  return {
    cp,
    issued,
    agentKey,
    sent,
    send,
    verifyOptions,
    advance: (seconds: number) => {
      nowMs += seconds * 1000;
    },
  };
}

describe("Mapae request proofs", () => {
  it("accepts a signed request once and rejects its replay", async () => {
    const t = await setup();
    const req = await t.send(`${ORIGIN}/v1/orders?dry_run=false#frag`, {
      method: "post",
      body: "{}",
    });
    assert.equal(t.sent[0].init?.redirect, "manual");

    const ok = await verifyMapaeRequest(req, t.verifyOptions());
    assert.ok(ok.valid);
    assert.equal(ok.proof?.htm, "POST");
    assert.equal(ok.proof?.htu, `${ORIGIN}/v1/orders?dry_run=false`);
    assert.equal(ok.proof?.ath, mapaeTokenHash(t.issued.token));

    const replay = await verifyMapaeRequest(req, t.verifyOptions());
    assert.deepEqual(
      replay.valid ? undefined : replay.reason,
      "proof_replayed",
      "same proof twice is rejected",
    );

    const second = await t.send(`${ORIGIN}/v1/orders?dry_run=false`, { method: "POST" });
    assert.equal((await verifyMapaeRequest(second, t.verifyOptions())).valid, true);
  });

  it("accepts a Fetch API Request with an absolute URL", async () => {
    const t = await setup();
    const req = await t.send(`${ORIGIN}/items`);
    const request = new Request(`${ORIGIN}/items`, { headers: req.headers });
    assert.equal((await verifyMapaeRequest(request, t.verifyOptions())).valid, true);
  });

  it("requires a proof for a bound token and rejects malformed or foreign proofs", async () => {
    const t = await setup();
    const req = await t.send(`${ORIGIN}/items`);
    const headers = new Headers(req.headers);
    const reason = async (h: MapaeHttpRequest["headers"]) => {
      const res = await verifyMapaeRequest({ ...req, headers: h }, t.verifyOptions());
      return res.valid ? "valid" : res.reason;
    };

    const withoutProof = new Headers(headers);
    withoutProof.delete(MAPAE_PROOF_HEADER);
    assert.equal(await reason(withoutProof), "proof_required");

    const garbage = new Headers(headers);
    garbage.set(MAPAE_PROOF_HEADER, "not-a-proof");
    assert.equal(await reason(garbage), "invalid_proof");

    const other = generateKeyPairSync("ed25519");
    const forged = await createMapaeProof({
      token: t.issued.token,
      method: "GET",
      url: `${ORIGIN}/items`,
      sign: signerFor(other.privateKey),
      now: NOW,
    });
    const foreign = new Headers(headers);
    foreign.set(MAPAE_PROOF_HEADER, forged);
    assert.equal(await reason(foreign), "invalid_proof");

    const proof = headers.get(MAPAE_PROOF_HEADER)!;
    assert.equal(
      await reason({
        authorization: headers.get("authorization")!,
        "mapae-proof": [proof, proof],
      }),
      "invalid_proof",
    );
  });

  it("rejects a proof used for another method, path, query, origin or token", async () => {
    const t = await setup();
    const req = await t.send(`${ORIGIN}/v1/orders?amount=1`, { method: "POST" });
    const reason = async (r: MapaeHttpRequest, o: Partial<VerifyMapaeRequestOptions> = {}) => {
      const res = await verifyMapaeRequest(r, t.verifyOptions(o));
      return res.valid ? "valid" : res.reason;
    };

    assert.equal(await reason({ ...req, method: "DELETE" }), "proof_mismatch");
    assert.equal(await reason({ ...req, url: "/v1/refunds?amount=1" }), "proof_mismatch");
    assert.equal(await reason({ ...req, url: "/v1/orders?amount=1000" }), "proof_mismatch");
    // Service B forwards the request with an absolute URL naming A: B's own origin decides.
    assert.equal(
      await reason(
        { ...req, url: `${ORIGIN}/v1/orders?amount=1` },
        { origin: "https://b.example" },
      ),
      "proof_mismatch",
    );

    // A second Mapae for the same agent key cannot reuse the first one's proof.
    const reissued = await t.cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      publicKey: formatAgentPublicKey(t.agentKey.publicKey),
    });
    const swapped = new Headers(req.headers);
    swapped.set("authorization", `Mapae ${reissued.token}`);
    assert.equal(await reason({ ...req, headers: swapped }), "proof_mismatch");

    assert.equal(await reason(req), "valid");
  });

  it("does not let a path starting with // replace the configured origin", async () => {
    const t = await setup();
    const req = await t.send("https://evil.example/x");
    assert.equal(
      (await verifyMapaeRequest({ ...req, url: "//evil.example/x" }, t.verifyOptions())).valid,
      false,
    );
  });

  it("accepts any of several configured origins", async () => {
    const t = await setup();
    const req = await t.send("https://alt.example.com/items");
    const res = await verifyMapaeRequest(
      req,
      t.verifyOptions({ origin: [ORIGIN, "https://alt.example.com"] }),
    );
    assert.equal(res.valid, true);
  });

  it("enforces the freshness window in both directions", async () => {
    const t = await setup();
    const reasonAt = async (req: MapaeHttpRequest, offsetSeconds: number) => {
      const res = await verifyMapaeRequest(
        req,
        t.verifyOptions({ now: new Date(NOW.getTime() + offsetSeconds * 1000) }),
      );
      return res.valid ? "valid" : res.reason;
    };
    assert.equal(await reasonAt(await t.send(`${ORIGIN}/a`), 61), "proof_stale");
    assert.equal(await reasonAt(await t.send(`${ORIGIN}/a`), -61), "proof_stale");
    assert.equal(await reasonAt(await t.send(`${ORIGIN}/a`), 60), "valid");
    const res = await verifyMapaeRequest(
      await t.send(`${ORIGIN}/a`),
      t.verifyOptions({ now: new Date(NOW.getTime() + 100_000), maxProofSkewSeconds: 120 }),
    );
    assert.equal(res.valid, true);
  });

  it("passes a keyless Mapae as before unless the service requires a bound key", async () => {
    const t = await setup({ bound: false });
    const req = await t.send(`${ORIGIN}/items`);
    assert.equal(new Headers(req.headers).has(MAPAE_PROOF_HEADER), false);
    assert.equal(t.sent[0].init?.redirect, undefined);

    const ok = await verifyMapaeRequest(req, t.verifyOptions());
    assert.ok(ok.valid);
    assert.equal(ok.proof, null);

    const strict = await verifyMapaeRequest(req, t.verifyOptions({ requireBoundKey: true }));
    assert.equal(strict.valid ? undefined : strict.reason, "key_not_bound");
    if (!strict.valid) {
      assert.equal(mapaeAuthenticateHeader(strict), 'Mapae error="key_not_bound"');
    }
  });

  it("refuses to send a bound token without a signer", async () => {
    const t = await setup();
    let called = false;
    const mapaeFetch = createMapaeFetch({
      getToken: () => t.issued.token,
      fetch: async () => {
        called = true;
        return new Response("ok");
      },
    });
    await assert.rejects(() => mapaeFetch(`${ORIGIN}/items`), /bound to an agent key/);
    assert.equal(called, false);
  });

  it("signs the payload segment under the http-request context", async () => {
    const t = await setup();
    let seen: { context: string; data: string } | undefined;
    const proof = await createMapaeProof({
      token: t.issued.token,
      method: "get",
      url: `${ORIGIN}/x`,
      now: NOW,
      sign: (context, data) => {
        seen = { context, data: Buffer.from(data).toString("ascii") };
        return signerFor(t.agentKey.privateKey)(context, data);
      },
    });
    assert.equal(seen?.context, MAPAE_PROOF_CONTEXT);
    assert.equal(seen?.data, proof.split(".")[0]);
    const claims = JSON.parse(Buffer.from(proof.split(".")[0], "base64url").toString("utf8"));
    assert.equal(claims.htm, "GET");
    assert.equal(claims.iat, NOW.getTime() / 1000);
    assert.match(claims.jti, /^[A-Za-z0-9_-]{22}$/);
  });
});

describe("createMemoryReplayStore", () => {
  it("remembers a key until it expires", () => {
    let now = 0;
    const store = createMemoryReplayStore({ now: () => now });
    assert.equal(store.remember("k", 5_000), true);
    assert.equal(store.remember("k", 5_000), false);
    now = 5_000;
    assert.equal(store.remember("k", 10_000), true);
    assert.equal(store.remember("other", 10_000), true);
  });
});
