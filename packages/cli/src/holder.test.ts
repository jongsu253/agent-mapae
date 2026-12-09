import { describe, it } from "vitest";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MapaeControlPlane } from "@agent-mapae/core";
import { runOtp, runVerify, runWhoami } from "./holder.js";

describe("Holder CLI helpers", () => {
  it("inspects claims via runWhoami and verifies against a JWKS file via runVerify", async () => {
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test" });
    const issued = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1", domain: "acme.example" },
      actorId: "usr_1",
    });

    const summary = runWhoami(issued.token);
    assert.equal(summary.mapaeId, issued.record.mapaeId);
    assert.equal(summary.agentId, issued.record.identity.agentId);
    assert.equal(summary.version, 1);

    const dir = await mkdtemp(join(tmpdir(), "mapae-jwks-"));
    const jwksPath = join(dir, "jwks.json");
    try {
      await writeFile(jwksPath, JSON.stringify(cp.getJwks()), "utf8");
      const ok = await runVerify({
        token: issued.token,
        jwksSource: jwksPath,
        expectedIssuer: "https://mapae.test",
      });
      assert.equal(ok.valid, true);

      const wrongIssuer = await runVerify({
        token: issued.token,
        jwksSource: jwksPath,
        expectedIssuer: "https://other.test",
      });
      assert.equal(wrongIssuer.valid, false);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("generates TOTP codes from env variables without exposing seeds in argv", () => {
    const res = runOtp({
      service: "github",
      env: { MAPAE_TOTP_SEED_GITHUB: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" },
      timestampMs: 59_000,
    });
    assert.equal(res.service, "github");
    assert.equal(res.code, "287082");

    assert.throws(() => runOtp({ service: "github", env: {} }), /MAPAE_TOTP_SEED_GITHUB/);
  });

  it("refuses to generate TOTP codes when MAPAE_TOKEN is expired", async () => {
    const issuedAt = new Date("2026-01-01T00:00:00Z");
    const cp = new MapaeControlPlane({
      issuer: "https://mapae.test",
      clock: () => issuedAt,
    });
    const issued = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      ttlSeconds: 60,
    });

    assert.throws(
      () =>
        runOtp({
          service: "github",
          env: {
            MAPAE_TOKEN: issued.token,
            MAPAE_TOTP_SEED_GITHUB: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
          },
          timestampMs: new Date("2026-01-01T00:05:00Z").getTime(),
        }),
      /expired/,
    );
  });
});
