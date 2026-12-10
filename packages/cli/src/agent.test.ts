import { describe, it } from "vitest";
import assert from "node:assert/strict";
import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createMapaeSocketClient, generateAgentKeyFile } from "@agent-mapae/agent-socket";
import { MapaeControlPlane } from "@agent-mapae/core";
import { createMockProviderRegistry } from "@agent-mapae/providers-mock";
import { formatAgentExportLines, runAgentDaemon } from "./agent.js";

describe("agent-mapae agent daemon command", () => {
  it("loads secrets from env, scrubs them, and serves them over a private socket", async () => {
    const dir = await mkdtemp(join(tmpdir(), "mapae-cli-agent-"));
    const keyFile = join(dir, "agent.key");
    const { publicKey } = await generateAgentKeyFile(keyFile);
    const cp = new MapaeControlPlane({
      issuer: "https://mapae.test",
      providers: createMockProviderRegistry(),
    });
    const issued = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      publicKey,
    });

    const env: Record<string, string | undefined> = {
      MAPAE_TOKEN: issued.token,
      MAPAE_TOTP_SEED_GITHUB: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
      MAPAE_AGENT_KEY_FILE: keyFile,
      PATH: "/usr/bin",
    };
    const running = await runAgentDaemon({ env });
    try {
      assert.equal(env.MAPAE_TOKEN, undefined);
      assert.equal(env.MAPAE_TOTP_SEED_GITHUB, undefined);
      assert.equal(env.PATH, "/usr/bin");

      const socketPath = running.daemon.socketPath;
      assert.equal((await stat(dirname(socketPath))).mode & 0o777, 0o700);
      assert.match(running.exportLines, /^MAPAE_SOCK=.+; export MAPAE_SOCK;$/m);

      const client = createMapaeSocketClient({ socketPath });
      assert.equal((await client.whoami()).publicKey, publicKey);
      assert.match((await client.totp("github")).code, /^\d{6}$/);

      await running.close();
      await assert.rejects(stat(dirname(socketPath)), { code: "ENOENT" });
    } finally {
      await running.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("fails closed without MAPAE_TOKEN", async () => {
    await assert.rejects(runAgentDaemon({ env: {} }), /Missing MAPAE_TOKEN/);
  });

  it("quotes socket paths in the export lines", () => {
    assert.equal(
      formatAgentExportLines("/tmp/a b/agent.sock", 42).split("\n")[0],
      "MAPAE_SOCK='/tmp/a b/agent.sock'; export MAPAE_SOCK;",
    );
  });
});
