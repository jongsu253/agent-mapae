import { describe, it } from "vitest";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import {
  MAPAE_A2A_EXTENSION_URI,
  MapaeControlPlane,
  ProviderRegistry,
  buildMapaeAgentCard,
  buildMapaeAgentCardExtension,
  formatAgentPublicKey,
  verifyMapaeAgentCard,
  type A2aAgentCard,
  type CapabilityProvider,
  type FetchLike,
  type MapaeAgentCardBase,
  type MapaeAgentCardParams,
} from "./index.js";

const ISSUER = "https://mapae.test";
const JWKS_URI = `${ISSUER}/.well-known/jwks.json`;

const BASE: MapaeAgentCardBase = {
  name: "Zero",
  description: "Research agent",
  supportedInterfaces: [
    { url: "https://zero.example/a2a", protocolBinding: "JSONRPC", protocolVersion: "1.0" },
  ],
  version: "1.0.0",
  capabilities: {
    streaming: true,
    extensions: [{ uri: "https://example.com/ext/other/v1", required: false }],
  },
  defaultInputModes: ["text/plain"],
  defaultOutputModes: ["text/plain"],
  skills: [{ id: "research", name: "Research", description: "Finds sources", tags: ["research"] }],
};

const emailWithMetadata: CapabilityProvider = {
  kind: "email",
  providerId: "stub-email",
  async provision(ctx) {
    return {
      kind: "email",
      providerId: "stub-email",
      externalRef: `inbox:${ctx.identity.agentId}`,
      status: "active",
      updatedAt: new Date().toISOString(),
      metadata: { address: "zero@acme.example", inboxSecretHint: "do-not-publish" },
    };
  },
  async suspend(_id, binding) {
    return { ...binding, status: "suspended" };
  },
  async revoke(_id, binding) {
    return { ...binding, status: "revoked" };
  },
  async getStatus(_id, binding) {
    return binding.status;
  },
};

function agentKey(): string {
  return formatAgentPublicKey(generateKeyPairSync("ed25519").publicKey);
}

async function setup(clock: () => Date = () => new Date(), publicKey?: string) {
  const providers = new ProviderRegistry();
  providers.register(emailWithMetadata);
  const cp = new MapaeControlPlane({ issuer: ISSUER, providers, clock });
  const issued = await cp.issue({
    name: "Zero",
    sponsor: { organizationId: "org_1", sponsorId: "usr_1", domain: "acme.example" },
    actorId: "usr_1",
    capabilities: ["email"],
    publicKey,
  });
  const card = buildMapaeAgentCard(issued.record, BASE, {
    issuer: ISSUER,
    algorithms: ["EdDSA"],
    now: clock(),
  });
  const jwksFetch: FetchLike = async (input) => {
    assert.equal(String(input), JWKS_URI);
    return Response.json(cp.getJwks());
  };
  return { cp, issued, card, jwksFetch };
}

function mapaeParams(card: A2aAgentCard): MapaeAgentCardParams {
  const ext = card.capabilities.extensions?.find((e) => e.uri === MAPAE_A2A_EXTENSION_URI);
  assert.ok(ext);
  return ext.params as unknown as MapaeAgentCardParams;
}

function withParams(card: A2aAgentCard, patch: Partial<MapaeAgentCardParams>): A2aAgentCard {
  return {
    ...card,
    capabilities: {
      ...card.capabilities,
      extensions: card.capabilities.extensions?.map((e) =>
        e.uri === MAPAE_A2A_EXTENSION_URI
          ? { ...e, params: { ...(e.params as object), ...patch } }
          : e,
      ),
    },
  };
}

describe("buildMapaeAgentCard", () => {
  it("merges the Mapae extension into caller A2A fields with non-secret identity only", async () => {
    const { issued, card } = await setup();

    assert.equal(card.name, "Zero");
    assert.equal(card.capabilities.streaming, true);
    assert.deepEqual(
      card.capabilities.extensions?.map((e) => e.uri),
      ["https://example.com/ext/other/v1", MAPAE_A2A_EXTENSION_URI],
    );

    assert.deepEqual(mapaeParams(card), {
      issuer: ISSUER,
      jwksUri: JWKS_URI,
      mapaeId: issued.record.mapaeId,
      agentId: issued.record.identity.agentId,
      version: 1,
      sponsor: { organizationId: "org_1", sponsorId: "usr_1", domain: "acme.example" },
      algorithms: ["EdDSA"],
      expiresAt: issued.record.expiresAt,
      tokenType: "mapae+jwt",
      presentation: { header: "Authorization", scheme: "Mapae" },
    });

    const serialized = JSON.stringify(card);
    assert.equal(serialized.includes(issued.token), false);
    for (const leaked of ["stub-email", "inbox:", "zero@acme.example", "do-not-publish"]) {
      assert.equal(serialized.includes(leaked), false, `card leaks ${leaked}`);
    }
  });

  it("replaces a stale Mapae extension and drops signatures from the base card", async () => {
    const { issued } = await setup();
    const stale = {
      ...BASE,
      capabilities: {
        extensions: [{ uri: MAPAE_A2A_EXTENSION_URI, params: { mapaeId: "mapae_old" } }],
      },
      signatures: [{ protected: "x", signature: "y" }],
    } as MapaeAgentCardBase;
    const card = buildMapaeAgentCard(issued.record, stale, {
      issuer: ISSUER,
      algorithms: ["EdDSA"],
    });

    assert.equal(card.capabilities.extensions?.length, 1);
    assert.equal(mapaeParams(card).mapaeId, issued.record.mapaeId);
    assert.equal("signatures" in card, false);
  });

  it("omits the extension for suspended, revoked, and expired Mapae", async () => {
    let now = new Date("2026-01-01T00:00:00Z");
    const { cp, issued } = await setup(() => now);
    const options = { issuer: ISSUER, algorithms: ["EdDSA"] as const };

    const expiredAt = new Date(Date.parse(issued.record.expiresAt ?? "") + 1000);
    assert.equal(
      buildMapaeAgentCardExtension(issued.record, { ...options, now: expiredAt }),
      undefined,
    );

    const suspended = await cp.suspend(issued.record.mapaeId, { actorId: "usr_1" });
    assert.equal(buildMapaeAgentCardExtension(suspended.record, { ...options, now }), undefined);
    const suspendedCard = buildMapaeAgentCard(suspended.record, BASE, { ...options, now });
    assert.deepEqual(
      suspendedCard.capabilities.extensions?.map((e) => e.uri),
      ["https://example.com/ext/other/v1"],
    );

    cp.resume(issued.record.mapaeId, { actorId: "usr_1" });
    const revoked = await cp.revoke(issued.record.mapaeId, { actorId: "usr_1" });
    now = new Date("2026-01-01T00:00:01Z");
    const revokedCard = buildMapaeAgentCard(
      revoked.record,
      { ...BASE, capabilities: {} },
      { ...options, now },
    );
    assert.equal(revokedCard.capabilities.extensions, undefined);
  });
});

describe("verifyMapaeAgentCard", () => {
  it("verifies a presented token against the card's issuer JWKS", async () => {
    const { issued, card, jwksFetch } = await setup();
    const result = await verifyMapaeAgentCard(JSON.parse(JSON.stringify(card)), issued.token, {
      trustedIssuers: [ISSUER],
      fetch: jwksFetch,
    });
    assert.equal(result.valid, true);
    assert.ok(result.valid);
    assert.equal(result.claims.jti, issued.record.mapaeId);
    assert.equal(result.params.agentId, issued.record.identity.agentId);
  });

  it("rejects a token that belongs to another agent or Mapae than the card", async () => {
    const { cp, issued, card, jwksFetch } = await setup();
    const other = await cp.issue({
      name: "Other",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
    });
    const otherAgent = await verifyMapaeAgentCard(card, other.token, {
      trustedIssuers: [ISSUER],
      fetch: jwksFetch,
    });
    assert.ok(!otherAgent.valid);
    assert.equal(otherAgent.reason, "card_mismatch");

    const otherMapae = withParams(card, { mapaeId: "mapae_other" });
    const mismatch = await verifyMapaeAgentCard(otherMapae, issued.token, {
      trustedIssuers: [ISSUER],
      fetch: jwksFetch,
    });
    assert.ok(!mismatch.valid);
    assert.equal(mismatch.reason, "card_mismatch");
  });

  it("rejects a token older than the version the card advertises", async () => {
    const { cp, issued, jwksFetch } = await setup();
    const reissued = await cp.reissue(issued.record.mapaeId, { actorId: "usr_1" });
    const card = buildMapaeAgentCard(reissued.record, BASE, {
      issuer: ISSUER,
      algorithms: ["EdDSA"],
    });

    const stale = await verifyMapaeAgentCard(card, issued.token, {
      trustedIssuers: [ISSUER],
      fetch: jwksFetch,
    });
    assert.ok(!stale.valid);
    assert.equal(stale.reason, "card_mismatch");
    assert.equal(
      (
        await verifyMapaeAgentCard(card, reissued.token, {
          trustedIssuers: [ISSUER],
          fetch: jwksFetch,
        })
      ).valid,
      true,
    );
  });

  it("rejects a token from a different issuer than the card names", async () => {
    const { issued, card } = await setup();
    const rogue = new MapaeControlPlane({ issuer: "https://rogue.test" });
    const rogueIssued = await rogue.issue({
      agentId: issued.record.identity.agentId,
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
    });
    const result = await verifyMapaeAgentCard(card, rogueIssued.token, {
      trustedIssuers: [ISSUER],
      jwks: rogue.getJwks(),
    });
    assert.ok(!result.valid);
    assert.equal(result.reason, "issuer_mismatch");
  });

  it("rejects an unpinned issuer before fetching anything", async () => {
    const { issued, card } = await setup();
    let fetched = false;
    const result = await verifyMapaeAgentCard(card, issued.token, {
      trustedIssuers: ["https://other-issuer.test"],
      fetch: async () => {
        fetched = true;
        return Response.json({ keys: [] });
      },
    });
    assert.ok(!result.valid);
    assert.equal(result.reason, "untrusted_issuer");
    assert.equal(fetched, false);
  });

  it("rejects non-HTTPS and cross-origin JWKS URIs", async () => {
    const { issued, card, jwksFetch } = await setup();

    const httpCard = withParams(card, {
      issuer: "http://mapae.test",
      jwksUri: "http://mapae.test/.well-known/jwks.json",
    });
    const insecure = await verifyMapaeAgentCard(httpCard, issued.token, {
      trustedIssuers: ["http://mapae.test"],
      fetch: jwksFetch,
    });
    assert.ok(!insecure.valid);
    assert.equal(insecure.reason, "insecure_jwks_uri");

    const crossOrigin = withParams(card, { jwksUri: "https://attacker.test/jwks.json" });
    const pinned = await verifyMapaeAgentCard(crossOrigin, issued.token, {
      trustedIssuers: [ISSUER],
      fetch: jwksFetch,
    });
    assert.ok(!pinned.valid);
    assert.equal(pinned.reason, "insecure_jwks_uri");

    const loopback = withParams(card, {
      issuer: "http://127.0.0.1:3700",
      jwksUri: "http://127.0.0.1:3700/.well-known/jwks.json",
    });
    const loopbackDenied = await verifyMapaeAgentCard(loopback, issued.token, {
      trustedIssuers: ["http://127.0.0.1:3700"],
      fetch: jwksFetch,
    });
    assert.ok(!loopbackDenied.valid);
    assert.equal(loopbackDenied.reason, "insecure_jwks_uri");
  });

  it("bounds the JWKS response size and reports fetch failures", async () => {
    const { issued, card } = await setup();
    const huge = await verifyMapaeAgentCard(card, issued.token, {
      trustedIssuers: [ISSUER],
      maxJwksBytes: 32,
      fetch: async () => new Response(JSON.stringify({ keys: [], pad: "x".repeat(100) })),
    });
    assert.ok(!huge.valid);
    assert.equal(huge.reason, "jwks_unavailable");

    const notFound = await verifyMapaeAgentCard(card, issued.token, {
      trustedIssuers: [ISSUER],
      fetch: async () => new Response("nope", { status: 404 }),
    });
    assert.ok(!notFound.valid);
    assert.equal(notFound.reason, "jwks_unavailable");

    const notJwks = await verifyMapaeAgentCard(card, issued.token, {
      trustedIssuers: [ISSUER],
      fetch: async () => Response.json({ hello: "world" }),
    });
    assert.ok(!notJwks.valid);
    assert.equal(notJwks.reason, "jwks_unavailable");
  });

  it("rejects malformed cards and cards without the Mapae extension", async () => {
    const { issued, card } = await setup();
    const cases: Array<[unknown, string]> = [
      [null, "malformed_card"],
      ["card", "malformed_card"],
      [{ name: "x" }, "malformed_card"],
      [{ capabilities: { extensions: "nope" } }, "malformed_card"],
      [{ capabilities: {} }, "missing_extension"],
      [
        { ...BASE, capabilities: { extensions: [{ uri: "https://other/v1" }] } },
        "missing_extension",
      ],
      [withParams(card, { version: 0 }), "malformed_card"],
      [withParams(card, { algorithms: ["HS256" as never] }), "malformed_card"],
      [withParams(card, { jwksUri: "not a url" }), "malformed_card"],
      [
        {
          ...card,
          capabilities: {
            extensions: [
              ...(card.capabilities.extensions ?? []),
              ...(card.capabilities.extensions ?? []),
            ],
          },
        },
        "malformed_card",
      ],
    ];
    for (const [input, reason] of cases) {
      const result = await verifyMapaeAgentCard(input, issued.token, {
        trustedIssuers: [ISSUER],
        jwks: { keys: [] },
      });
      assert.ok(!result.valid);
      assert.equal(result.reason, reason, JSON.stringify(input)?.slice(0, 80));
    }
  });

  it("allows loopback HTTP only when opted in", async () => {
    const localIssuer = "http://127.0.0.1:3700";
    const local = new MapaeControlPlane({ issuer: localIssuer });
    const localIssued = await local.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
    });
    const card = buildMapaeAgentCard(localIssued.record, BASE, {
      issuer: localIssuer,
      algorithms: ["EdDSA"],
    });
    const result = await verifyMapaeAgentCard(card, localIssued.token, {
      trustedIssuers: [localIssuer],
      allowLoopbackHttp: true,
      fetch: async () => Response.json(local.getJwks()),
    });
    assert.equal(result.valid, true);
  });

  it("requires trustedIssuers: a missing or empty list rejects every card", async () => {
    const { issued, card, jwksFetch } = await setup();
    const missing = await verifyMapaeAgentCard(card, issued.token, {
      fetch: jwksFetch,
    } as never);
    assert.ok(!missing.valid);
    assert.equal(missing.reason, "untrusted_issuer");

    const empty = await verifyMapaeAgentCard(card, issued.token, {
      trustedIssuers: [],
      fetch: jwksFetch,
    });
    assert.ok(!empty.valid);
    assert.equal(empty.reason, "untrusted_issuer");
  });
});

describe("agent key binding", () => {
  it("binds an agent-supplied key into the token and the card", async () => {
    const key = agentKey();
    const { issued, card, jwksFetch } = await setup(undefined, key);
    assert.equal(issued.record.identity.publicKey, key);
    assert.equal(mapaeParams(card).publicKey, key);

    const result = await verifyMapaeAgentCard(card, issued.token, {
      trustedIssuers: [ISSUER],
      requireBoundKey: true,
      fetch: jwksFetch,
    });
    assert.ok(result.valid);
    assert.deepEqual(result.claims.cnf, { jwk: { kty: "OKP", crv: "Ed25519", x: key.slice(8) } });
  });

  it("issues without a key binding when the agent supplies no key", async () => {
    const { issued, card, jwksFetch } = await setup();
    assert.equal(issued.record.identity.publicKey, undefined);
    assert.equal("publicKey" in mapaeParams(card), false);

    const allowed = await verifyMapaeAgentCard(card, issued.token, {
      trustedIssuers: [ISSUER],
      fetch: jwksFetch,
    });
    assert.ok(allowed.valid);
    assert.equal(allowed.claims.cnf, undefined);

    const required = await verifyMapaeAgentCard(card, issued.token, {
      trustedIssuers: [ISSUER],
      requireBoundKey: true,
      fetch: jwksFetch,
    });
    assert.ok(!required.valid);
    assert.equal(required.reason, "key_not_bound");
  });

  it("rejects a card whose publicKey differs from the key bound in the token", async () => {
    const bound = await setup(undefined, agentKey());
    const swapped = await verifyMapaeAgentCard(
      withParams(bound.card, { publicKey: agentKey() }),
      bound.issued.token,
      { trustedIssuers: [ISSUER], fetch: bound.jwksFetch },
    );
    assert.ok(!swapped.valid);
    assert.equal(swapped.reason, "card_mismatch");

    const unbound = await setup();
    const claimed = await verifyMapaeAgentCard(
      withParams(unbound.card, { publicKey: agentKey() }),
      unbound.issued.token,
      { trustedIssuers: [ISSUER], fetch: unbound.jwksFetch },
    );
    assert.ok(!claimed.valid);
    assert.equal(claimed.reason, "card_mismatch");

    const malformed = await verifyMapaeAgentCard(
      withParams(unbound.card, { publicKey: "ed25519:short" }),
      unbound.issued.token,
      { trustedIssuers: [ISSUER], fetch: unbound.jwksFetch },
    );
    assert.ok(!malformed.valid);
    assert.equal(malformed.reason, "malformed_card");
  });

  it("refuses to issue with a malformed agent public key", async () => {
    const cp = new MapaeControlPlane({ issuer: ISSUER });
    await assert.rejects(
      cp.issue({
        name: "Zero",
        publicKey: "rsa:abc",
        sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
        actorId: "usr_1",
      }),
      /ed25519:<base64url x>/,
    );
  });

  it("rejects a card whose sponsor or expiry differs from the token", async () => {
    const { issued, card, jwksFetch } = await setup();
    const opts = { trustedIssuers: [ISSUER], fetch: jwksFetch };

    const forgedSponsor = withParams(card, {
      sponsor: { organizationId: "org_acme", sponsorId: "ceo", domain: "acme.com" },
    });
    const sponsor = await verifyMapaeAgentCard(forgedSponsor, issued.token, opts);
    assert.ok(!sponsor.valid);
    assert.equal(sponsor.reason, "card_mismatch");

    const forgedExpiry = withParams(card, { expiresAt: "2099-01-01T00:00:00.000Z" });
    const expiry = await verifyMapaeAgentCard(forgedExpiry, issued.token, opts);
    assert.ok(!expiry.valid);
    assert.equal(expiry.reason, "card_mismatch");
  });

  it("accepts a token reissued after the card was fetched", async () => {
    const { cp, issued, card, jwksFetch } = await setup();
    const reissued = await cp.reissue(issued.record.mapaeId, {
      actorId: "usr_1",
      ttlSeconds: 7200,
    });
    const result = await verifyMapaeAgentCard(card, reissued.token, {
      trustedIssuers: [ISSUER],
      fetch: jwksFetch,
    });
    assert.equal(result.valid, true);
  });

  it("rejects a JWKS URI outside the issuer path (another tenant on the same host)", async () => {
    const acme = "https://saas.example/orgs/acme";
    const evil = new MapaeControlPlane({ issuer: acme });
    const evilIssued = await evil.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
    });
    const fetchEvil: FetchLike = async () => Response.json(evil.getJwks());
    const card = buildMapaeAgentCard(evilIssued.record, BASE, {
      issuer: acme,
      jwksUri: "https://saas.example/orgs/evil/.well-known/jwks.json",
      algorithms: ["EdDSA"],
    });

    for (const jwksUri of [
      "https://saas.example/orgs/evil/.well-known/jwks.json",
      "https://saas.example/orgs/acme-evil/jwks.json",
    ]) {
      const result = await verifyMapaeAgentCard(withParams(card, { jwksUri }), evilIssued.token, {
        trustedIssuers: [acme],
        fetch: fetchEvil,
      });
      assert.ok(!result.valid);
      assert.equal(result.reason, "insecure_jwks_uri", jwksUri);
    }

    const own = withParams(card, { jwksUri: `${acme}/.well-known/jwks.json` });
    const ownResult = await verifyMapaeAgentCard(own, evilIssued.token, {
      trustedIssuers: [acme],
      fetch: fetchEvil,
    });
    assert.equal(ownResult.valid, true);
  });
});
