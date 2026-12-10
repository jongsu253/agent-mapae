import { verify as verifySignature, type KeyObject } from "node:crypto";
import {
  boundAgentPublicKey,
  formatAgentPublicKey,
  parseAgentPublicKey,
  type MapaeTokenClaims,
} from "@agent-mapae/core";

/** Environment variable that carries the daemon's Unix socket path to agent-side processes. */
export const MAPAE_SOCK_ENV = "MAPAE_SOCK";

/** Default upper bound for one framed request or response line, in bytes. */
export const DEFAULT_MAX_MESSAGE_BYTES = 64 * 1024;

/** Upper bound for the decoded `data` of a `sign` request, in bytes. */
export const MAX_SIGN_DATA_BYTES = 16 * 1024;

/**
 * Domain-separation prefix for agent proof-of-possession signatures.
 * The signed bytes are `prefix || context || 0x00 || data`. The prefix contains a NUL byte,
 * so the signed bytes can never equal a JWS signing input (`base64url.base64url`), and the
 * context label keeps signatures for one purpose from being replayed for another.
 */
export const AGENT_SIGNATURE_PREFIX = "agent-mapae/agent-signature/v1\0";

const CONTEXT_PATTERN = /^[a-z0-9][a-z0-9._:-]{0,63}$/;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]*$/;

export type AgentSocketOp = "whoami" | "present" | "totp" | "sign" | "public_key";

export const AGENT_SOCKET_OPS: readonly AgentSocketOp[] = [
  "whoami",
  "present",
  "totp",
  "sign",
  "public_key",
];

export type AgentSocketErrorCode =
  | "bad_request"
  | "unknown_op"
  | "message_too_large"
  | "too_many_connections"
  | "unusable"
  | "not_configured"
  | "not_found"
  | "internal";

export type AgentSocketRequest =
  | { readonly id?: string | number; readonly op: "whoami" }
  | { readonly id?: string | number; readonly op: "present" }
  | { readonly id?: string | number; readonly op: "public_key" }
  | { readonly id?: string | number; readonly op: "totp"; readonly service: string }
  | {
      readonly id?: string | number;
      readonly op: "sign";
      readonly context: string;
      /** base64url-encoded bytes to sign */
      readonly data: string;
    };

export type AgentSocketResponse =
  | { readonly id: string | number | null; readonly ok: true; readonly result: unknown }
  | {
      readonly id: string | number | null;
      readonly ok: false;
      readonly error: { readonly code: AgentSocketErrorCode; readonly message: string };
    };

export interface AgentWhoami {
  readonly mapaeId: unknown;
  readonly version: unknown;
  readonly agentId: unknown;
  readonly name: unknown;
  readonly issuer: unknown;
  readonly sponsor: unknown;
  readonly status: "active" | "expired";
  readonly usable: boolean;
  readonly issuedAt?: string;
  readonly expiresAt?: string;
  readonly capabilities: unknown;
  /** Agent public key in `ed25519:<x>` form, when the daemon holds the agent private key. */
  readonly publicKey?: string;
}

export interface AgentPresentation {
  readonly token: string;
  readonly mapaeId: string;
  readonly version: number;
  readonly expiresAt?: string;
}

export interface AgentTotp {
  readonly service: string;
  readonly code: string;
  readonly expiresInSeconds: number;
}

export interface AgentSignature {
  readonly alg: "EdDSA";
  readonly context: string;
  readonly publicKey: string;
  /** base64url-encoded Ed25519 signature over the domain-separated payload */
  readonly signature: string;
}

export interface AgentPublicKey {
  readonly alg: "EdDSA";
  readonly publicKey: string;
}

export function isValidSignatureContext(context: string): boolean {
  return CONTEXT_PATTERN.test(context);
}

export function decodeSignData(data: string): Buffer {
  if (!BASE64URL_PATTERN.test(data)) {
    throw new Error("data must be base64url-encoded");
  }
  return Buffer.from(data, "base64url");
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

export { formatAgentPublicKey, parseAgentPublicKey };

/**
 * Verifies an agent proof-of-possession signature produced by the daemon's `sign` op
 * against the agent's `identity.publicKey`.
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
