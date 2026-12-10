import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  type KeyObject,
} from "node:crypto";
import { open, readFile, stat } from "node:fs/promises";
import { formatAgentPublicKey } from "./protocol.js";

/**
 * Generates an Ed25519 agent key pair, writes the private key as PKCS#8 PEM to `path`
 * (mode 0600, refusing to overwrite an existing file), and returns the public key
 * in `ed25519:<x>` form for `IssueMapaeRequest.publicKey`.
 */
export async function generateAgentKeyFile(path: string): Promise<{ readonly publicKey: string }> {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = privateKey.export({ format: "pem", type: "pkcs8" }) as string;
  const handle = await open(path, "wx", 0o600);
  try {
    await handle.writeFile(pem, "utf8");
  } finally {
    await handle.close();
  }
  return { publicKey: formatAgentPublicKey(publicKey) };
}

/**
 * Loads an Ed25519 agent private key from a PKCS#8 PEM file. Refuses files readable or
 * writable by group or others, like ssh refuses unprotected private key files.
 */
export async function loadAgentPrivateKeyFile(path: string): Promise<KeyObject> {
  const info = await stat(path);
  if (process.platform !== "win32" && (info.mode & 0o077) !== 0) {
    throw new Error(`Agent key file ${path} must not be accessible by group or others (chmod 600)`);
  }
  const pem = await readFile(path, "utf8");
  return parseAgentPrivateKey(pem);
}

export function parseAgentPrivateKey(pem: string | KeyObject): KeyObject {
  let key: KeyObject;
  try {
    key = typeof pem === "string" ? createPrivateKey(pem) : pem;
  } catch {
    throw new Error("Agent private key is not a valid PEM private key");
  }
  if (key.type !== "private" || key.asymmetricKeyType !== "ed25519") {
    throw new Error("Agent private key must be an Ed25519 private key");
  }
  return key;
}

export function agentPublicKeyOf(privateKey: KeyObject): string {
  return formatAgentPublicKey(createPublicKey(privateKey));
}
