import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { MapaeControlPlane, ProviderRegistry } from "@agent-mapae/core";
import { createDnsTxtVerificationProvider } from "./index.js";

describe("DNS TXT verification provider", () => {
  it("verifies single and multi-chunk TXT records and tracks live DNS status", async () => {
    let records: string[][] = [["mapae-org=", "org_acme"]];
    const provider = createDnsTxtVerificationProvider({
      resolveTxt: async (hostname) => {
        assert.equal(hostname, "_agent-mapae.acme.example");
        return records;
      },
    });

    const cp = new MapaeControlPlane({
      issuer: "https://mapae.test",
      providers: new ProviderRegistry().register(provider),
    });

    const issued = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_acme", sponsorId: "usr_1", domain: "acme.example" },
      actorId: "usr_1",
      capabilities: ["verification"],
    });

    const binding = issued.record.capabilities.verification!;
    assert.equal(binding.status, "active");
    assert.equal(binding.externalRef, "_agent-mapae.acme.example");
    assert.equal(binding.metadata?.verifiedRecord, "mapae-org=org_acme");

    assert.equal(await provider.getStatus(issued.record.mapaeId, binding), "active");

    records = [["mapae-org=other_org"]];
    assert.equal(await provider.getStatus(issued.record.mapaeId, binding), "failed");
  });

  it("fails gracefully on missing domain or mismatched TXT record", async () => {
    const provider = createDnsTxtVerificationProvider({
      resolveTxt: async () => [["unrelated=record"]],
    });

    const cp = new MapaeControlPlane({
      issuer: "https://mapae.test",
      providers: new ProviderRegistry().register(provider),
    });

    const noDomain = await cp.issue({
      name: "NoDomain",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      capabilities: ["verification"],
    });
    assert.equal(noDomain.partialFailures.length, 1);
    assert.match(noDomain.partialFailures[0].error, /sponsor\.domain/);

    const mismatch = await cp.issue({
      name: "Mismatch",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1", domain: "acme.example" },
      actorId: "usr_1",
      capabilities: ["verification"],
    });
    assert.equal(mismatch.partialFailures.length, 1);
    assert.match(mismatch.partialFailures[0].error, /DNS TXT verification failed/);
  });
});
