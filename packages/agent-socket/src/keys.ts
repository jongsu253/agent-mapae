import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  type KeyObject,
} from "node:crypto";
import { open, readFile, stat } from "node:fs/promises";
import { parseEnv } from "node:util";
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
 * Refuses a secret file unless it is a regular file owned by the current user with no group or
 * other access, like ssh refuses unprotected private key files.
 */
export async function assertPrivateFile(path: string, label: string): Promise<void> {
  const info = await stat(path);
  if (!info.isFile()) {
    throw new Error(`${label} ${path} must be a regular file`);
  }
  if (process.platform === "win32") return;
  if (typeof process.getuid === "function" && info.uid !== process.getuid()) {
    throw new Error(`${label} ${path} must be owned by the current user`);
  }
  if ((info.mode & 0o077) !== 0) {
    throw new Error(`${label} ${path} must not be accessible by group or others (chmod 600)`);
  }
}

/** Loads an Ed25519 agent private key from a PKCS#8 PEM file that passes `assertPrivateFile`. */
export async function loadAgentPrivateKeyFile(path: string): Promise<KeyObject> {
  await assertPrivateFile(path, "Agent key file");
  const pem = await readFile(path, "utf8");
  return parseAgentPrivateKey(pem);
}

/**
 * Reads a dotenv-format secrets file (`MAPAE_TOKEN=...`, `MAPAE_TOTP_SEED_<SERVICE>=...`) that
 * passes `assertPrivateFile`. Giving the daemon its secrets this way keeps them out of its
 * process environment block, which stays readable to same-user processes (`ps eww`,
 * `/proc/<pid>/environ`) for the daemon's lifetime.
 */
export async function loadAgentSecretsFile(path: string): Promise<Record<string, string>> {
  await assertPrivateFile(path, "Secrets file");
  const content = await readFile(path, "utf8");
  let parsed: Record<string, string | undefined>;
  try {
    parsed = parseEnv(content) as Record<string, string | undefined>;
  } catch {
    // Never echo the parser's message, which may quote file contents.
    throw new Error(`Secrets file ${path} is not valid dotenv syntax`);
  }
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(parsed)) {
    if (value !== undefined) out[key] = value;
  }
  return out;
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
