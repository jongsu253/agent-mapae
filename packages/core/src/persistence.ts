import {
  createCipheriv,
  createDecipheriv,
  createPrivateKey,
  createPublicKey,
  randomBytes,
} from "node:crypto";
import { lstatSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import type { SigningKeyPair } from "./crypto.js";
import type { AuditEvent, MapaeRecord } from "./types.js";

export interface ControlPlaneState {
  readonly issuer: string;
  readonly keys: readonly SigningKeyPair[];
  readonly records: readonly MapaeRecord[];
  readonly auditLog: readonly AuditEvent[];
}

export interface ControlPlaneStore {
  load(): ControlPlaneState | undefined;
  save(state: ControlPlaneState): void;
}

interface EncryptedStore extends ControlPlaneStore {
  readonly vault: {
    get(key: string): string | undefined;
    set(key: string, value: string): void;
    delete(key: string): void;
    listPrefix(prefix: string): readonly string[];
  };
  close(): void;
}

type StoredKey = Pick<SigningKeyPair, "kid" | "createdAt" | "retiredAt"> & { pkcs8: string };
type StoredState = Omit<ControlPlaneState, "keys"> & { keys: StoredKey[] };

function serializeKey({ kid, createdAt, retiredAt, privateKey }: SigningKeyPair): StoredKey {
  const pkcs8 = privateKey.export({ type: "pkcs8", format: "der" }).toString("base64");
  return { kid, createdAt, retiredAt, pkcs8 };
}

function restoreKey({ pkcs8, ...metadata }: StoredKey): SigningKeyPair {
  const privateKey = createPrivateKey({
    key: Buffer.from(pkcs8, "base64"),
    type: "pkcs8",
    format: "der",
  });
  const publicKey = createPublicKey(privateKey);
  const jwk = publicKey.export({ format: "jwk" }) as { x?: string; pub?: string };
  const pair = { ...metadata, publicKey, privateKey };
  const kid = metadata.kid;
  if (privateKey.asymmetricKeyType === "ed25519" && jwk.x) {
    return {
      ...pair,
      alg: "EdDSA",
      publicJwk: { kty: "OKP", crv: "Ed25519", x: jwk.x, kid, use: "sig", alg: "EdDSA" },
    };
  }
  if (privateKey.asymmetricKeyType === "ml-dsa-65" && jwk.pub) {
    return {
      ...pair,
      alg: "ML-DSA-65",
      publicJwk: { kty: "AKP", pub: jwk.pub, kid, use: "sig", alg: "ML-DSA-65" },
    };
  }
  throw new Error("Unsupported signing key");
}

type Snapshot = "state" | "vault";
const version = 1;
const schema =
  "CREATE TABLE snapshots (id TEXT PRIMARY KEY CHECK (id IN ('state','vault')), payload BLOB NOT NULL) STRICT";

function context(id: Snapshot) {
  return Buffer.from(`agent-mapae:${version}:${id}`);
}

function seal(key: Buffer, id: Snapshot, data: unknown) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(context(id));
  const ciphertext = cipher.update(JSON.stringify(data));
  return Buffer.concat([nonce, ciphertext, cipher.final(), cipher.getAuthTag()]);
}

function read(db: DatabaseSync, key: Buffer, id: Snapshot): unknown {
  const bytes = db.prepare("SELECT payload FROM snapshots WHERE id = ?").get(id)?.payload;
  if (!(bytes instanceof Uint8Array) || bytes.length < 28) throw new Error("Invalid snapshot");
  const decipher = createDecipheriv("aes-256-gcm", key, bytes.subarray(0, 12), {
    authTagLength: 16,
  });
  decipher.setAAD(context(id));
  decipher.setAuthTag(bytes.subarray(-16));
  const plain = Buffer.concat([decipher.update(bytes.subarray(12, -16)), decipher.final()]);
  return JSON.parse(plain.toString("utf8"));
}

function openFile(path: string) {
  if (!path || path === ":memory:" || path.includes("\0")) throw new Error("Invalid store path");
  const file = resolve(path);
  const existing = lstatSync(file, { throwIfNoEntry: false });
  if (!existing) writeFileSync(file, "", { flag: "wx", mode: 0o600 });
  else if (!existing.isFile() || !existing.size) throw new Error("Invalid store file");

  const { DatabaseSync } = process.getBuiltinModule("node:sqlite");
  return { db: new DatabaseSync(file), existing: !!existing };
}

function initialize(db: DatabaseSync, key: Buffer, existing: boolean) {
  // Acquire the exclusive lock before reading and retain it across commits.
  db.exec("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE");
  if (!existing) {
    db.exec(`PRAGMA user_version = ${version}; ${schema}`);
    const insert = db.prepare("INSERT INTO snapshots (id, payload) VALUES (?, ?)");
    insert.run("state", seal(key, "state", null));
    insert.run("vault", seal(key, "vault", []));
  }
  const objects = db.prepare("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL").all();
  if (
    objects.length !== 1 ||
    objects[0].sql !== schema ||
    db.prepare("PRAGMA user_version").get()?.user_version !== version ||
    db.prepare("PRAGMA integrity_check").get()?.integrity_check !== "ok"
  ) {
    throw new Error("Invalid store format");
  }
  db.exec("COMMIT");
}

/** One local server per file. Supply the base64 encoding of 32 random bytes separately. */
export function openEncryptedStore(path: string, keyBase64: string): EncryptedStore {
  const key = Buffer.from(keyBase64, "base64");
  if (key.length !== 32 || key.toString("base64") !== keyBase64) {
    throw new Error("Expected a base64-encoded 32-byte store key");
  }

  let connection: DatabaseSync | undefined;
  try {
    const { db, existing } = openFile(path);
    connection = db;
    initialize(db, key, existing);
    function load(): ControlPlaneState | undefined {
      const state = read(db, key, "state") as StoredState | null;
      if (state === null) return undefined;
      if (
        typeof state.issuer !== "string" ||
        !Array.isArray(state.records) ||
        !Array.isArray(state.auditLog)
      ) {
        throw new Error("Invalid control plane state");
      }
      return { ...state, keys: state.keys.map(restoreKey) };
    }
    function secrets() {
      return new Map(read(db, key, "vault") as [string, string][]);
    }
    function write(id: Snapshot, data: unknown) {
      try {
        const result = db
          .prepare("UPDATE snapshots SET payload = ? WHERE id = ?")
          .run(seal(key, id, data), id);
        if (result.changes !== 1) throw new Error("Missing snapshot");
      } catch {
        // JSON serialization errors can include private metadata.
        throw new Error("Cannot save encrypted snapshot");
      }
    }

    // Authenticate both snapshots before allowing any updates, even on a vault-only open.
    load();
    secrets();
    return {
      load,
      save(state) {
        write("state", { ...state, keys: state.keys.map(serializeKey) });
      },
      vault: {
        get: (name) => secrets().get(name),
        listPrefix: (prefix) => [...secrets().keys()].filter((name) => name.startsWith(prefix)),
        set(name, value) {
          write("vault", [...secrets().set(name, value)]);
        },
        delete(name) {
          const vault = secrets();
          if (vault.delete(name)) write("vault", [...vault]);
        },
      },
      close() {
        if (db.isOpen) db.close();
        key.fill(0);
      },
    };
  } catch {
    connection?.close();
    key.fill(0);
    throw new Error(
      "Cannot open encrypted store. Check file access, exclusive lock, format and key.",
    );
  }
}
