import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { MapaeControlPlane, ProviderRegistry } from "@agent-mapae/core";
import {
  InMemoryAliasStore,
  createAgentMailProvider,
  createResendEmailProvider,
  createSmtpImapEmailProvider,
  type FetchLike,
} from "./index.js";

interface RecordedRequest {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
}

function makeMockFetch(handler: (req: RecordedRequest) => { status: number; body?: unknown }): {
  fetch: FetchLike;
  requests: RecordedRequest[];
} {
  const requests: RecordedRequest[] = [];
  const fetch: FetchLike = async (input, init) => {
    const url = typeof input === "string" ? input : input.toString();
    const method = init?.method ?? "GET";
    const headers = (init?.headers ?? {}) as Record<string, string>;
    const body = typeof init?.body === "string" ? (JSON.parse(init.body) as unknown) : undefined;

    requests.push({ url, method, headers, body });
    const result = handler({ url, method, headers, body });
    return new Response(result.body !== undefined ? JSON.stringify(result.body) : null, {
      status: result.status,
      headers: { "Content-Type": "application/json" },
    });
  };
  return { fetch, requests };
}

describe("Resend email provider", () => {
  it("provisions, suspends via control plane gate, checks status, and revokes idempotently", async () => {
    const { fetch, requests } = makeMockFetch((req) => {
      if (req.method === "POST" && req.url === "https://api.resend.com/inboxes") {
        return { status: 201, body: { object: "inbox", id: "inbox_res_1" } };
      }
      if (req.method === "GET" && req.url === "https://api.resend.com/inboxes/inbox_res_1") {
        return { status: 200, body: { id: "inbox_res_1" } };
      }
      if (req.method === "DELETE" && req.url === "https://api.resend.com/inboxes/inbox_res_1") {
        return { status: 404 };
      }
      return { status: 500, body: { error: "unexpected" } };
    });

    const provider = createResendEmailProvider({ apiKey: "re_test_key", fetch });
    const registry = new ProviderRegistry().register(provider);
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers: registry });

    const issued = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1", domain: "acme.example" },
      actorId: "usr_1",
      capabilities: ["email"],
    });

    assert.equal(issued.record.capabilities.email?.externalRef, "zero@agents.acme.example");
    assert.equal(issued.record.capabilities.email?.metadata?.inboxId, "inbox_res_1");
    assert.equal(requests[0].headers["User-Agent"], "agent-mapae/0.0.1");
    assert.equal(requests[0].headers["Authorization"], "Bearer re_test_key");

    const suspended = await cp.suspend(issued.record.mapaeId, { actorId: "usr_1" });
    assert.equal(suspended.record.capabilities.email?.status, "suspended");
    assert.equal(
      suspended.record.capabilities.email?.metadata?.suspendStrategy,
      "control-plane-gate",
    );

    const status = await provider.getStatus(
      issued.record.mapaeId,
      suspended.record.capabilities.email!,
    );
    assert.equal(status, "suspended");

    const revoked = await cp.revoke(issued.record.mapaeId, { actorId: "usr_1" });
    assert.equal(revoked.record.capabilities.email?.status, "revoked");
  });

  it("propagates HTTP errors on provision failure", async () => {
    const { fetch } = makeMockFetch(() => ({ status: 403, body: { message: "forbidden" } }));
    const provider = createResendEmailProvider({ apiKey: "bad", fetch });

    await assert.rejects(
      () =>
        provider.provision({
          mapaeId: "mapae_1",
          identity: {
            agentId: "agt_1",
            name: "Zero",
            publicKey: "ed25519:x",
            sponsor: { organizationId: "org_1", sponsorId: "usr_1", domain: "acme.example" },
            createdAt: new Date().toISOString(),
          },
        }),
      /Resend provision failed: 403/,
    );
  });
});

describe("AgentMail email provider", () => {
  it("provisions with client_id, suspends via PATCH deactivated, and handles 202/404/409", async () => {
    let serverStatus = "active";
    let deleting = false;
    const { fetch, requests } = makeMockFetch((req) => {
      if (req.method === "POST" && req.url === "https://api.agentmail.to/v0/inboxes") {
        return {
          status: 201,
          body: {
            inbox_id: "zero@agents.acme.example",
            email: "zero@agents.acme.example",
            status: "active",
          },
        };
      }
      if (req.method === "PATCH") {
        serverStatus = "deactivated";
        return { status: 200, body: { status: "deactivated" } };
      }
      if (req.method === "GET") {
        if (deleting) {
          return { status: 409, body: { error: "resource_deleting" } };
        }
        return { status: 200, body: { status: serverStatus } };
      }
      if (req.method === "DELETE") {
        deleting = true;
        return { status: 202 };
      }
      return { status: 500 };
    });

    const provider = createAgentMailProvider({ apiKey: "am_test_key", fetch });
    const registry = new ProviderRegistry().register(provider);
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers: registry });

    const issued = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1", domain: "acme.example" },
      actorId: "usr_1",
      capabilities: ["email"],
    });

    assert.equal(issued.record.capabilities.email?.externalRef, "zero@agents.acme.example");
    assert.deepEqual(
      (requests[0].body as Record<string, unknown>).client_id,
      issued.record.mapaeId,
    );

    const suspended = await cp.suspend(issued.record.mapaeId, { actorId: "usr_1" });
    assert.equal(suspended.record.capabilities.email?.status, "suspended");
    assert.equal(
      await provider.getStatus(issued.record.mapaeId, suspended.record.capabilities.email!),
      "suspended",
    );

    const revoked = await cp.revoke(issued.record.mapaeId, { actorId: "usr_1" });
    assert.equal(revoked.record.capabilities.email?.status, "revoked");
    assert.equal(
      await provider.getStatus(issued.record.mapaeId, revoked.record.capabilities.email!),
      "revoked",
    );
  });
});

describe("SMTP+IMAP email provider", () => {
  it("supports catch-all and plus-alias routing without leaking secrets", async () => {
    const store = new InMemoryAliasStore();
    const catchAll = createSmtpImapEmailProvider({
      smtp: { host: "smtp.acme.example", port: 587, user: "mailer" },
      imap: { host: "imap.acme.example", port: 993, user: "mailer" },
      store,
    });
    const plusAlias = createSmtpImapEmailProvider({
      addressingMode: "plus-alias",
      baseLocalPart: "bots",
      smtp: { host: "smtp.acme.example", port: 587 },
      imap: { host: "imap.acme.example", port: 993 },
      store,
    });

    const cp = new MapaeControlPlane({
      issuer: "https://mapae.test",
      providers: new ProviderRegistry().register(catchAll),
    });

    const issued = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1", domain: "acme.example" },
      actorId: "usr_1",
      capabilities: ["email"],
    });

    const binding = issued.record.capabilities.email!;
    assert.equal(binding.externalRef, "zero@agents.acme.example");
    assert.equal(binding.metadata?.smtpHost, "smtp.acme.example");
    assert.equal("pass" in (binding.metadata ?? {}), false);
    assert.equal("password" in (binding.metadata ?? {}), false);

    const plusBinding = await plusAlias.provision({
      mapaeId: "mapae_plus",
      identity: issued.record.identity,
    });
    assert.equal(plusBinding.externalRef, "bots+zero@agents.acme.example");

    await assert.rejects(
      () =>
        catchAll.provision({
          mapaeId: "mapae_other",
          identity: { ...issued.record.identity, agentId: "agt_other" },
        }),
      /Email alias already assigned/,
    );
  });

  it("propagates connectivity check errors", async () => {
    const provider = createSmtpImapEmailProvider({
      domain: "agents.acme.example",
      smtp: { host: "smtp.acme.example", port: 587 },
      imap: { host: "imap.acme.example", port: 993 },
      verifyConnectivity: async () => {
        throw new Error("SMTP connection refused");
      },
    });

    await assert.rejects(
      () =>
        provider.provision({
          mapaeId: "mapae_1",
          identity: {
            agentId: "agt_1",
            name: "Zero",
            publicKey: "ed25519:x",
            sponsor: { organizationId: "org_1", sponsorId: "usr_1", domain: "acme.example" },
            createdAt: new Date().toISOString(),
          },
        }),
      /SMTP connection refused/,
    );
  });
});

describe("Cross-provider domain portability", () => {
  it("preserves agentId and portable email address across Resend -> AgentMail -> SMTP+IMAP", async () => {
    const { fetch: resendFetch } = makeMockFetch(() => ({
      status: 201,
      body: { id: "inbox_res_99" },
    }));
    const { fetch: agentMailFetch } = makeMockFetch(() => ({
      status: 201,
      body: { inbox_id: "zero@agents.acme.example", email: "zero@agents.acme.example" },
    }));

    const registry = new ProviderRegistry().register(
      createResendEmailProvider({ apiKey: "re_1", fetch: resendFetch }),
    );
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers: registry });

    const v1 = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_acme", sponsorId: "usr_1", domain: "acme.example" },
      actorId: "usr_1",
      capabilities: ["email"],
    });
    assert.equal(v1.record.version, 1);
    assert.equal(v1.record.capabilities.email?.providerId, "resend");
    assert.equal(v1.record.capabilities.email?.externalRef, "zero@agents.acme.example");

    registry.replace(createAgentMailProvider({ apiKey: "am_1", fetch: agentMailFetch }));
    const v2 = await cp.reissue(v1.record.mapaeId, {
      actorId: "usr_1",
      replaceCapabilities: ["email"],
    });
    assert.equal(v2.record.version, 2);
    assert.equal(v2.record.identity.agentId, v1.record.identity.agentId);
    assert.equal(v2.record.capabilities.email?.providerId, "agentmail");
    assert.equal(v2.record.capabilities.email?.externalRef, "zero@agents.acme.example");

    registry.replace(
      createSmtpImapEmailProvider({
        smtp: { host: "mail.acme.example", port: 587 },
        imap: { host: "mail.acme.example", port: 993 },
      }),
    );
    const v3 = await cp.reissue(v1.record.mapaeId, {
      actorId: "usr_1",
      replaceCapabilities: ["email"],
    });
    assert.equal(v3.record.version, 3);
    assert.equal(v3.record.identity.agentId, v1.record.identity.agentId);
    assert.equal(v3.record.capabilities.email?.providerId, "smtp-imap");
    assert.equal(v3.record.capabilities.email?.externalRef, "zero@agents.acme.example");
  });
});
