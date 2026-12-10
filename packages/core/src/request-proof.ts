import { createHash, randomBytes } from "node:crypto";
import { boundAgentPublicKey, type MapaeTokenClaims } from "./crypto.js";
import { verifyMapaePossession } from "./possession.js";

/** Header that carries the per-request proof next to `Authorization: Mapae <token>`. */
export const MAPAE_PROOF_HEADER = "Mapae-Proof";

/** Signature context for request proofs (signed bytes: `prefix || context || 0x00 || payload`). */
export const MAPAE_PROOF_CONTEXT = "http-request";

/** Default accepted distance, in seconds, between a proof's `iat` and the verifier's clock. */
export const DEFAULT_MAPAE_PROOF_SKEW_SECONDS = 60;

/** How long, in multiples of the accepted skew, a verifier remembers an accepted proof. */
export const MAPAE_PROOF_REPLAY_TTL_SKEWS = 3;

/** Upper bound for a `Mapae-Proof` header value, in bytes. */
export const MAX_MAPAE_PROOF_BYTES = 8 * 1024;

const SEGMENT_PATTERN = /^[A-Za-z0-9_-]+$/;
const JTI_PATTERN = /^[A-Za-z0-9_-]{22,128}$/;

/** Claims of a request proof. Field names follow DPoP (RFC 9449). */
export interface MapaeProofClaims {
  /** HTTP method, upper case. */
  readonly htm: string;
  /** Target URL: origin, path and query, without fragment or credentials. */
  readonly htu: string;
  /** base64url SHA-256 of the presented Mapae token. */
  readonly ath: string;
  /** Creation time, seconds since the epoch. */
  readonly iat: number;
  /** Single-use random identifier, at least 128 bits, base64url. */
  readonly jti: string;
}

/**
 * Signs `data` under `context` with the agent key the issuer bound into the token.
 * The MAPAE_SOCK client's `sign` fits as is.
 */
export type MapaeProofSigner = (
  context: string,
  data: Uint8Array,
) => Promise<{ readonly signature: string }> | { readonly signature: string };

/**
 * Remembers proofs a verifier has accepted. `remember` must atomically record `key` for `ttlMs`
 * milliseconds of the store's own clock and return `false` when the key is already recorded.
 * Every verifier instance behind one origin must share the same store.
 */
export interface MapaeReplayStore {
  remember(key: string, ttlMs: number): boolean | Promise<boolean>;
}

export type MapaeProofFailureReason =
  | "proof_required"
  | "invalid_proof"
  | "proof_mismatch"
  | "proof_stale"
  | "proof_replayed";

export type VerifyMapaeProofResult =
  | { readonly valid: true; readonly proof: MapaeProofClaims }
  | {
      readonly valid: false;
      readonly reason: MapaeProofFailureReason;
      readonly detail?: string;
    };

/** base64url SHA-256 of a token, as carried in a proof's `ath`. */
export function mapaeTokenHash(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("base64url");
}

/** The `htu` form of a URL: origin, path and query, without fragment or credentials. */
export function mapaeProofUrl(url: string | URL): string {
  const parsed = new URL(url);
  return `${parsed.origin}${parsed.pathname}${parsed.search}`;
}

/** Builds and signs a `Mapae-Proof` header value for one request. */
export async function createMapaeProof(input: {
  readonly token: string;
  readonly method: string;
  readonly url: string | URL;
  readonly sign: MapaeProofSigner;
  readonly now?: Date;
}): Promise<string> {
  const claims: MapaeProofClaims = {
    htm: input.method.toUpperCase(),
    htu: mapaeProofUrl(input.url),
    ath: mapaeTokenHash(input.token),
    iat: Math.floor((input.now ?? new Date()).getTime() / 1000),
    jti: randomBytes(16).toString("base64url"),
  };
  const payload = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url");
  const { signature } = await input.sign(MAPAE_PROOF_CONTEXT, Buffer.from(payload, "ascii"));
  return `${payload}.${signature}`;
}

/**
 * In-process replay store for a single verifier instance. Services running more than one
 * instance need a shared store (for example Redis `SET key 1 NX PX ttlMs`).
 */
export function createMemoryReplayStore(
  options: { readonly now?: () => number } = {},
): MapaeReplayStore {
  const now = options.now ?? Date.now;
  const seen = new Map<string, number>();
  let nextSweep = 0;
  return {
    remember(key, ttlMs) {
      const current = now();
      if (current >= nextSweep) {
        for (const [k, exp] of seen) {
          if (exp <= current) seen.delete(k);
        }
        nextSweep = current + 1_000;
      }
      const existing = seen.get(key);
      if (existing !== undefined && existing > current) return false;
      seen.set(key, current + ttlMs);
      return true;
    },
  };
}

function parseProof(
  proof: string,
): { payload: string; signature: string; claims: MapaeProofClaims } | undefined {
  if (proof.length > MAX_MAPAE_PROOF_BYTES) return undefined;
  const parts = proof.split(".");
  if (parts.length !== 2 || !parts.every((p) => SEGMENT_PATTERN.test(p))) return undefined;
  const [payload, signature] = parts;
  let raw: Partial<Record<keyof MapaeProofClaims, unknown>>;
  try {
    raw = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as typeof raw;
  } catch {
    return undefined;
  }
  if (
    typeof raw !== "object" ||
    raw === null ||
    typeof raw.htm !== "string" ||
    typeof raw.htu !== "string" ||
    typeof raw.ath !== "string" ||
    typeof raw.iat !== "number" ||
    !Number.isInteger(raw.iat) ||
    typeof raw.jti !== "string" ||
    !JTI_PATTERN.test(raw.jti)
  ) {
    return undefined;
  }
  return {
    payload,
    signature,
    claims: { htm: raw.htm, htu: raw.htu, ath: raw.ath, iat: raw.iat, jti: raw.jti },
  };
}

/**
 * Checks a `Mapae-Proof` against a verified token that carries a bound agent key, in order:
 * signature by the bound key, method / URL / token match, freshness, then single use.
 * `expectedUrls` are the URLs this request may have been addressed to, built from the service's
 * own configured origins — never from the request's Host header.
 */
export async function verifyMapaeProof(input: {
  readonly proof: string | undefined;
  readonly token: string;
  readonly claims: MapaeTokenClaims;
  readonly method: string;
  readonly expectedUrls: readonly string[];
  readonly replayStore: MapaeReplayStore;
  readonly now?: Date;
  readonly maxSkewSeconds?: number;
}): Promise<VerifyMapaeProofResult> {
  const boundKey = boundAgentPublicKey(input.claims);
  if (!boundKey) {
    return { valid: false, reason: "invalid_proof", detail: "Token has no bound agent key" };
  }
  if (input.proof === undefined) {
    return {
      valid: false,
      reason: "proof_required",
      detail: `Token is bound to an agent key; send a ${MAPAE_PROOF_HEADER} header`,
    };
  }
  const parsed = parseProof(input.proof);
  if (!parsed) {
    return { valid: false, reason: "invalid_proof", detail: "Malformed proof" };
  }
  if (
    !verifyMapaePossession({
      claims: input.claims,
      context: MAPAE_PROOF_CONTEXT,
      data: Buffer.from(parsed.payload, "ascii"),
      signature: parsed.signature,
    })
  ) {
    return {
      valid: false,
      reason: "invalid_proof",
      detail: "Signature does not match the bound key",
    };
  }

  const { claims } = parsed;
  if (claims.htm !== input.method.toUpperCase()) {
    return { valid: false, reason: "proof_mismatch", detail: "Method differs from the proof" };
  }
  if (!input.expectedUrls.includes(claims.htu)) {
    return { valid: false, reason: "proof_mismatch", detail: "URL differs from the proof" };
  }
  if (claims.ath !== mapaeTokenHash(input.token)) {
    return { valid: false, reason: "proof_mismatch", detail: "Proof was made for another token" };
  }

  const skew = input.maxSkewSeconds ?? DEFAULT_MAPAE_PROOF_SKEW_SECONDS;
  const nowSeconds = (input.now ?? new Date()).getTime() / 1000;
  if (!Number.isFinite(skew) || skew <= 0 || !Number.isFinite(nowSeconds)) {
    throw new TypeError("maxSkewSeconds and now must be finite, and maxSkewSeconds positive");
  }
  if (Math.abs(nowSeconds - claims.iat) > skew) {
    return { valid: false, reason: "proof_stale", detail: `Proof iat is outside ±${skew}s` };
  }

  // Accepted iat spans 2×skew of verifier time; one more skew covers clock offsets between
  // verifier instances and the store.
  const fresh = await input.replayStore.remember(
    `${boundKey}:${claims.jti}`,
    MAPAE_PROOF_REPLAY_TTL_SKEWS * skew * 1000,
  );
  if (!fresh) {
    return { valid: false, reason: "proof_replayed", detail: "Proof was already used" };
  }
  return { valid: true, proof: claims };
}
