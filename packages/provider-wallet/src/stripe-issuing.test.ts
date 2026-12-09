import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { MapaeControlPlane, ProviderRegistry } from "@agent-mapae/core";
import { createStripeIssuingWalletProvider, type FetchLike } from "./index.js";

describe("Stripe Issuing wallet provider", () => {
  it("creates virtual card with spending controls, suspends, cancels, and never leaks PAN/CVC", async () => {
    const requests: Array<{ method: string; url: string; contentType?: string; body?: string }> =
      [];
    let cardStatus = "active";

    const fetch: FetchLike = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = init?.method ?? "GET";
      const headers = (init?.headers ?? {}) as Record<string, string>;
      const body = typeof init?.body === "string" ? init.body : undefined;
      requests.push({ method, url, contentType: headers["Content-Type"], body });

      if (method === "POST" && url.endsWith("/issuing/cards")) {
        return new Response(
          JSON.stringify({ id: "ic_123", last4: "4242", status: "active", currency: "usd" }),
          { status: 200 },
        );
      }
      if (method === "POST" && url.endsWith("/issuing/cards/ic_123")) {
        const params = new URLSearchParams(body ?? "");
        cardStatus = params.get("status") ?? cardStatus;
        return new Response(JSON.stringify({ id: "ic_123", status: cardStatus }), { status: 200 });
      }
      if (method === "GET" && url.endsWith("/issuing/cards/ic_123")) {
        return new Response(JSON.stringify({ id: "ic_123", status: cardStatus }), { status: 200 });
      }
      return new Response(null, { status: 500 });
    };

    const provider = createStripeIssuingWalletProvider({
      secretKey: "sk_test_fake",
      cardholderId: "ich_1",
      blockedCategories: ["gambling"],
      fetch,
    });

    const cp = new MapaeControlPlane({
      issuer: "https://mapae.test",
      providers: new ProviderRegistry().register(provider),
    });

    const issued = await cp.issue({
      name: "BuyerBot",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      capabilities: ["wallet"],
      capabilityConfigs: { wallet: { budgetUsd: 250 } },
    });

    const binding = issued.record.capabilities.wallet!;
    assert.equal(binding.externalRef, "ic_123");
    assert.equal(binding.metadata?.limitCents, 25000);
    assert.equal(binding.metadata?.last4, "4242");
    assert.equal("number" in (binding.metadata ?? {}), false);
    assert.equal("cvc" in (binding.metadata ?? {}), false);
    assert.equal("secretKey" in (binding.metadata ?? {}), false);

    assert.equal(requests[0].contentType, "application/x-www-form-urlencoded");
    const form = new URLSearchParams(requests[0].body);
    assert.equal(form.get("type"), "virtual");
    assert.equal(form.get("spending_controls[spending_limits][0][amount]"), "25000");
    assert.equal(form.get("spending_controls[blocked_categories][0]"), "gambling");

    const suspended = await cp.suspend(issued.record.mapaeId, { actorId: "usr_1" });
    assert.equal(suspended.record.capabilities.wallet?.status, "suspended");
    assert.equal(
      await provider.getStatus(issued.record.mapaeId, suspended.record.capabilities.wallet!),
      "suspended",
    );

    const revoked = await cp.revoke(issued.record.mapaeId, { actorId: "usr_1" });
    assert.equal(revoked.record.capabilities.wallet?.status, "revoked");
    assert.equal(
      await provider.getStatus(issued.record.mapaeId, revoked.record.capabilities.wallet!),
      "revoked",
    );
  });
});
