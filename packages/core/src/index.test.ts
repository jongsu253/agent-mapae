import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { isMapaeUsable, type MapaeRecord, type MapaeStatus } from "./index.js";

function makeRecord(status: MapaeStatus): MapaeRecord {
  return {
    mapaeId: "mapae_001",
    version: 1,
    status,
    issuedAt: "2026-12-09T00:00:00.000Z",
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
  };
}

describe("isMapaeUsable", () => {
  it("returns true only when status is active", () => {
    assert.equal(isMapaeUsable(makeRecord("active")), true);

    const nonActiveStatuses: MapaeStatus[] = [
      "requested",
      "provisioning",
      "rotating",
      "suspended",
      "revoked",
    ];

    for (const status of nonActiveStatuses) {
      assert.equal(isMapaeUsable(makeRecord(status)), false, `expected ${status} to be unusable`);
    }
  });
});
