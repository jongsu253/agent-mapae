import assert from "node:assert/strict";
import { randomBytes, sign, verify } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, beforeEach, describe, it } from "vitest";
import { generateSigningKeyPair } from "./crypto.js";
import { openEncryptedStore, type ControlPlaneState } from "./persistence.js";

const timestamp = "2026-12-10T12:00:00.000Z";
function snapshot(): ControlPlaneState {
  return {
    issuer: "https://private-issuer.example",
    keys: [
      { ...generateSigningKeyPair("old-key"), retiredAt: timestamp },
      generateSigningKeyPair("new-key", new Date(timestamp), "ML-DSA-65"),
    ],
    records: [
      {
        mapaeId: "mapae_1",
        version: 2,
        status: "revoked",
        issuedAt: timestamp,
        updatedAt: timestamp,
        revokedAt: timestamp,
        revocationReason: "private revocation reason",
        identity: {
          name: "private agent name",
          agentId: "agt_1",
          createdAt: timestamp,
          sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
        },
        capabilities: {
          auth: {
            kind: "auth",
            providerId: "provider",
            status: "failed",
            updatedAt: timestamp,
            error: "private failure",
          },
        },
      },
    ],
    auditLog: [
      {
        eventId: "evt_1",
        mapaeId: "mapae_1",
        agentId: "agt_1",
        action: "mapae.revoked",
        actorId: "private actor",
        timestamp,
        detail: { version: 2 },
      },
    ],
  };
}

describe("encrypted local store", () => {
  let dir: string;
  let path: string;
  const key = randomBytes(32).toString("base64");
  const stores: ReturnType<typeof openEncryptedStore>[] = [];
  function open(secret = key) {
    const store = openEncryptedStore(path, secret);
    stores.push(store);
    return store;
  }
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "mapae-store-"));
    path = join(dir, "private.sqlite");
  });
  afterEach(() => {
    for (const store of stores.splice(0)) store.close();
    rmSync(dir, { recursive: true, force: true });
  });

  it("preserves records, audit events, both signing algorithms and retirement across restart", () => {
    const state = snapshot();
    const store = open();
    assert.equal(store.load(), undefined);
    store.save(state);
    store.close();

    const restored = open().load();
    assert.ok(restored);
    assert.equal(restored.issuer, state.issuer);
    assert.deepEqual(restored.records, state.records);
    assert.deepEqual(restored.auditLog, state.auditLog);
    assert.equal(restored.keys.length, 2);
    const message = Buffer.from("proof");
    for (const [i, { privateKey, publicKey, ...metadata }] of restored.keys.entries()) {
      const { privateKey: originalPrivate, publicKey: originalPublic, ...original } = state.keys[i];
      assert.deepEqual(metadata, original);
      assert.ok(publicKey.equals(originalPublic));
      assert.ok(verify(null, message, publicKey, sign(null, message, originalPrivate)));
      assert.ok(verify(null, message, originalPublic, sign(null, message, privateKey)));
    }
  });

  it("preserves vault edits and keeps keys, values and private state out of plaintext", () => {
    const state = snapshot();
    const store = open();
    store.vault.set("cred:private-service", "private credential");
    store.save(state);
    store.vault.set("totp:private-service", "private seed");
    store.vault.set("cred:remove", "obsolete");
    store.vault.delete("cred:remove");
    store.close();
    assert.equal(statSync(path).mode & 0o777, 0o600);
    const bytes = readFileSync(path);
    for (const value of [
      key,
      state.issuer,
      "private agent name",
      "private actor",
      "private failure",
      "private-service",
      "private credential",
      "private seed",
      state.keys[0].privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"),
    ])
      assert.equal(bytes.includes(value), false);
    const restarted = open();
    assert.deepEqual(restarted.vault.listPrefix("cred:"), ["cred:private-service"]);
    assert.equal(restarted.vault.get("cred:private-service"), "private credential");
    assert.equal(restarted.vault.get("totp:private-service"), "private seed");
    assert.equal(restarted.vault.get("cred:remove"), undefined);
    assert.deepEqual(restarted.load()?.records, state.records);
  });

  it("excludes a second writer until close and rejects access through stale handles", () => {
    const first = open();
    assert.throws(() => open());
    first.vault.set("key", "value");
    assert.throws(() => open());
    first.close();
    const second = open();
    assert.throws(() => open());
    assert.equal(second.vault.get("key"), "value");
    assert.throws(() => first.vault.get("key"));
    assert.throws(() => first.save(snapshot()));
  });

  it("rejects unserializable metadata without disclosing it or losing the last commit", () => {
    const store = open();
    const state = snapshot();
    store.save(state);
    const detail: Record<string, unknown> = {};
    detail["private credential"] = detail;
    const invalid = { ...state, auditLog: [{ ...state.auditLog[0], detail }] };
    assert.throws(
      () => store.save(invalid),
      (error: Error) => !error.message.includes("private credential"),
    );
    store.close();
    assert.deepEqual(open().load()?.auditLog, state.auditLog);
  });

  it("rejects invalid base64, incorrect lengths and invalid paths without leaking inputs", () => {
    for (const value of [
      "",
      randomBytes(31).toString("base64"),
      randomBytes(33).toString("base64"),
      key + "!",
    ]) {
      assert.throws(() => open(value), /32-byte/);
    }
    assert.equal(existsSync(path), false);
    assert.throws(
      () => openEncryptedStore(join(path, "absent"), key),
      (error: Error) => !error.message.includes(path) && !error.message.includes(key),
    );
  });

  it("authenticates even a new vault and leaves the file unchanged on wrong key", () => {
    open().close();
    const before = readFileSync(path);
    assert.throws(() => open(randomBytes(32).toString("base64")));
    assert.deepEqual(readFileSync(path), before);
    assert.equal(open().load(), undefined);
  });

  it.each(["", "unrelated data"])(
    "does not initialize an existing truncated or foreign file (%s)",
    (data) => {
      writeFileSync(path, data);
      assert.throws(() => open());
      assert.equal(readFileSync(path, "utf8"), data);
    },
  );

  function inspect<T>(fn: (db: DatabaseSync) => T): T {
    const db = new DatabaseSync(path);
    try {
      return fn(db);
    } finally {
      db.close();
    }
  }

  it("uses a fresh nonce when the same snapshot is saved twice", () => {
    const state = snapshot();
    function saveAndReadNonce() {
      const store = open();
      store.save(state);
      store.close();
      return inspect(
        (db) =>
          db
            .prepare("SELECT substr(payload, 1, 12) AS nonce FROM snapshots WHERE id = 'state'")
            .get()?.nonce,
      );
    }
    assert.notDeepEqual(saveAndReadNonce(), saveAndReadNonce());
  });

  it.each([
    "PRAGMA user_version = 2",
    "ALTER TABLE snapshots ADD COLUMN unrecognized TEXT",
    "CREATE TRIGGER discard AFTER UPDATE ON snapshots BEGIN DELETE FROM snapshots; END",
    "DELETE FROM snapshots WHERE id = 'state'",
    "UPDATE snapshots SET payload = zeroblob(length(payload)) WHERE id = 'state'",
    "UPDATE snapshots SET payload = zeroblob(length(payload)) WHERE id = 'vault'",
    "UPDATE snapshots SET payload = (SELECT payload FROM snapshots WHERE id = 'state') WHERE id = 'vault'",
  ])("rejects tampering without resetting the store after %s", (sql) => {
    const store = open();
    store.save(snapshot());
    store.vault.set("service", "credential");
    store.close();
    inspect((db) => db.exec(sql));
    const before = readFileSync(path);
    assert.throws(() => open());
    assert.deepEqual(readFileSync(path), before);
  });
});
