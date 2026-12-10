import { verify as verifySignature, type KeyObject } from "node:crypto";
import { boundAgentPublicKey, parseAgentPublicKey, type MapaeTokenClaims } from "./crypto.js";

/**
 * Domain-separation prefix for agent proof-of-possession signatures.
 * The signed bytes are `prefix || context || 0x00 || data`. The prefix contains a NUL byte,
 * so the signed bytes can never equal a JWS signing input (`base64url.base64url`), and the
 * context label keeps signatures for one purpose from being replayed for another.
 */
export const AGENT_SIGNATURE_PREFIX = "agent-mapae/agent-signature/v1\0";

const CONTEXT_PATTERN = /^[a-z0-9][a-z0-9._:-]{0,63}$/;

export function isValidSignatureContext(context: string): boolean {
  return CONTEXT_PATTERN.test(context);
}

/** Builds the exact bytes an agent signature covers: `prefix || context || 0x00 || data`. */
export function buildAgentSignaturePayload(context: string, data: Uint8Array): Buffer {
  if (!isValidSignatureContext(context)) {
    throw new Error("context must match /^[a-z0-9][a-z0-9._:-]{0,63}$/");
  }
  return Buffer.concat([
    Buffer.from(AGENT_SIGNATURE_PREFIX, "utf8"),
    Buffer.from(context, "utf8"),
    Buffer.from([0]),
    data,
  ]);
}

/**
 * Verifies an agent proof-of-possession signature (as produced by the MAPAE_SOCK `sign` op)
 * against an `ed25519:<x>` agent public key you already trust.
 */
export function verifyAgentSignature(input: {
  readonly publicKey: string;
  readonly context: string;
  readonly data: Uint8Array;
  readonly signature: string;
}): boolean {
  if (!isValidSignatureContext(input.context)) return false;
  let key: KeyObject;
  try {
    key = parseAgentPublicKey(input.publicKey);
  } catch {
    return false;
  }
  const payload = buildAgentSignaturePayload(input.context, input.data);
  return verifySignature(null, payload, key, Buffer.from(input.signature, "base64url"));
}

/**
 * Checks that a peer holds the agent key the issuer bound into its Mapae token (`cnf`).
 * Pass `claims` only from a successful `verifyMapaeToken` / `verifyMapaeAgentCard` result, and
 * `data` as a fresh, single-use challenge the verifier chose; returns `false` when the token has no
 * bound key.
 */
export function verifyMapaePossession(input: {
  readonly claims: MapaeTokenClaims;
  readonly context: string;
  readonly data: Uint8Array;
  readonly signature: string;
}): boolean {
  const publicKey = boundAgentPublicKey(input.claims);
  if (!publicKey) return false;
  return verifyAgentSignature({
    publicKey,
    context: input.context,
    data: input.data,
    signature: input.signature,
  });
}
