import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  ALLOWED_TRANSITIONS,
  InvalidTransitionError,
  assertTransition,
  canTransition,
  isMapaeExpired,
  isMapaeUsable,
  summarizeCapabilities,
  type MapaeRecord,
  type MapaeStatus,
} from "./index.js";

function makeRecord(overrides: Partial<MapaeRecord> = {}): MapaeRecord {
  return {
    mapaeId: "mapae_001",
    version: 1,
    status: "active",
    issuedAt: "2026-12-09T00:00:00.000Z",
    updatedAt: "2026-12-09T00:00:00.000Z",
    identity: {
      agentId: "agt_001",
      name: "Zero",
      publicKey: "ed25519:placeholder",
      sponsor: {
        organizationId: "org_001",
        sponsorId: "usr_001",
        domain: "example.com",
      },
      createdAt: "2026-12-09T00:00:00.000Z",
    },
    capabilities: {},
    ...overrides,
  };
}

describe("lifecycle transitions", () => {
  it("allows every declared transition and rejects all others", () => {
    const allStatuses = Object.keys(ALLOWED_TRANSITIONS) as MapaeStatus[];
    for (const from of allStatuses) {
      for (const to of allStatuses) {
        const expected = ALLOWED_TRANSITIONS[from].includes(to);
        assert.equal(canTransition(from, to), expected, `${from} -> ${to}`);
        if (expected) {
          assert.doesNotThrow(() => assertTransition(from, to));
        } else {
          assert.throws(() => assertTransition(from, to), InvalidTransitionError);
        }
      }
    }
  });

  it("enforces revoked as a terminal state", () => {
    assert.deepEqual(ALLOWED_TRANSITIONS.revoked, []);
    assert.throws(() => assertTransition("revoked", "active"), InvalidTransitionError);
    assert.throws(() => assertTransition("revoked", "rotating"), InvalidTransitionError);
  });
});

describe("lifecycle projections", () => {
  it("computes expiration and usability without stored flags", () => {
    const future = "2026-12-10T00:00:00.000Z";
    const nowBefore = new Date("2026-12-09T12:00:00.000Z");
    const nowAtExp = new Date("2026-12-10T00:00:00.000Z");

    const active = makeRecord({ status: "active", expiresAt: future });
    assert.equal(isMapaeExpired(active, nowBefore), false);
    assert.equal(isMapaeUsable(active, nowBefore), true);
    assert.equal(isMapaeExpired(active, nowAtExp), true);
    assert.equal(isMapaeUsable(active, nowAtExp), false);

    const noExpiry = makeRecord({ status: "active" });
    assert.equal(isMapaeExpired(noExpiry, nowAtExp), false);
    assert.equal(isMapaeUsable(noExpiry, nowAtExp), true);

    for (const status of [
      "requested",
      "provisioning",
      "rotating",
      "suspended",
      "revoked",
    ] as const) {
      assert.equal(isMapaeUsable(makeRecord({ status, expiresAt: future }), nowBefore), false);
    }
  });

  it("summarizes capability binding statuses", () => {
    const record = makeRecord({
      capabilities: {
        email: {
          kind: "email",
          providerId: "mock-email",
          status: "active",
          updatedAt: "2026-12-09T00:00:00.000Z",
        },
        phone: {
          kind: "phone",
          providerId: "mock-phone",
          status: "failed",
          updatedAt: "2026-12-09T00:00:00.000Z",
          error: "quota exceeded",
        },
        wallet: {
          kind: "wallet",
          providerId: "mock-wallet",
          status: "suspended",
          updatedAt: "2026-12-09T00:00:00.000Z",
        },
      },
    });

    assert.deepEqual(summarizeCapabilities(record), {
      total: 3,
      active: 1,
      pending: 0,
      failed: 1,
      suspended: 1,
      revoked: 0,
    });
  });
});
