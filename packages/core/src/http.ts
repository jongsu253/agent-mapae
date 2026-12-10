import { verifyMapaeToken, type VerifyMapaeOptions, type VerifyMapaeResult } from "./crypto.js";
import {
  MAPAE_PROOF_HEADER,
  createMapaeProof,
  verifyMapaeProof,
  type MapaeProofClaims,
  type MapaeProofFailureReason,
  type MapaeProofSigner,
  type MapaeReplayStore,
} from "./request-proof.js";

export type FetchLike = typeof globalThis.fetch;

export interface MapaeFetchOptions {
  readonly getToken: () => string | Promise<string>;
  /**
   * Signs request proofs with the agent key bound into the token (for example the MAPAE_SOCK
   * client's `sign`). Required when the token carries a bound key (`cnf`).
   */
  readonly sign?: MapaeProofSigner;
  readonly scheme?: string;
  readonly allowedOrigins?: readonly string[];
  readonly fetch?: FetchLike;
  readonly clock?: () => Date;
}

export type HeaderBag = Headers | Readonly<Record<string, string | readonly string[] | undefined>>;

/** The parts of an incoming request the verifier reads. A Fetch API `Request` fits as is. */
export interface MapaeHttpRequest {
  readonly method: string;
  /** Absolute URL or path with query (`/v1/orders?x=1`); only the path and query are used. */
  readonly url: string;
  readonly headers: HeaderBag;
}

export interface VerifyMapaeRequestOptions extends VerifyMapaeOptions {
  /**
   * This service's own public origin(s), such as `https://api.example.com`. The proof's URL is
   * compared against these, never against the request's Host header.
   */
  readonly origin: string | readonly string[];
  /** Records accepted proofs; shared by every instance serving these origins. */
  readonly replayStore: MapaeReplayStore;
  /** Reject a Mapae without an issuer-bound agent key (default `false`). */
  readonly requireBoundKey?: boolean;
  /** Accepted distance between a proof's `iat` and `now`, in seconds (default 60). */
  readonly maxProofSkewSeconds?: number;
  readonly scheme?: string;
}

export type VerifyMapaeRequestResult =
  | {
      readonly valid: true;
      readonly claims: VerifyMapaeValid["claims"];
      readonly kid: string;
      /** The verified proof, or `null` for a Mapae without a bound agent key. */
      readonly proof: MapaeProofClaims | null;
    }
  | Exclude<VerifyMapaeResult, { readonly valid: true }>
  | {
      readonly valid: false;
      readonly reason: "missing_token" | "key_not_bound" | MapaeProofFailureReason;
      readonly detail?: string;
    };

type VerifyMapaeValid = Extract<VerifyMapaeResult, { readonly valid: true }>;

function readUnverifiedHasBoundKey(token: string): boolean {
  const payload = token.split(".")[1];
  if (!payload) return false;
  try {
    const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as {
      cnf?: unknown;
    };
    return typeof claims === "object" && claims !== null && claims.cnf !== undefined;
  } catch {
    return false;
  }
}

/**
 * Wraps fetch to attach `Authorization: Mapae <token>` and, for a token bound to an agent key,
 * a fresh `Mapae-Proof` per request, without exposing raw tokens to prompts. Requests that carry
 * a proof do not follow redirects, since the proof only covers the original URL.
 */
export function createMapaeFetch(options: MapaeFetchOptions): FetchLike {
  const scheme = options.scheme ?? "Mapae";
  const fetchFn = options.fetch ?? globalThis.fetch;

  return async (input, init) => {
    const rawUrl =
      input instanceof Request ? input.url : input instanceof URL ? input.href : String(input);
    if (options.allowedOrigins) {
      const parsed = new URL(rawUrl);
      if (!options.allowedOrigins.includes(parsed.origin)) {
        throw new Error(`Refusing to send Mapae token to disallowed origin: ${parsed.origin}`);
      }
    }

    const token = (await options.getToken()).trim();
    const headers = new Headers(input instanceof Request ? input.headers : undefined);
    if (init?.headers) {
      new Headers(init.headers).forEach((value, key) => {
        headers.set(key, value);
      });
    }
    headers.set("Authorization", `${scheme} ${token}`);
    headers.delete(MAPAE_PROOF_HEADER);

    if (!readUnverifiedHasBoundKey(token)) {
      return fetchFn(input, { ...init, headers });
    }
    if (!options.sign) {
      throw new Error(
        "This Mapae is bound to an agent key: pass sign to createMapaeFetch to attach request proofs",
      );
    }
    const method = init?.method ?? (input instanceof Request ? input.method : "GET");
    headers.set(
      MAPAE_PROOF_HEADER,
      await createMapaeProof({
        token,
        method,
        url: rawUrl,
        sign: options.sign,
        now: options.clock?.(),
      }),
    );
    return fetchFn(input, { ...init, headers, redirect: "manual" });
  };
}

function readHeader(headers: HeaderBag, name: string): string[] {
  if (headers instanceof Headers) {
    const value = headers.get(name);
    return value === null ? [] : [value];
  }
  const lower = name.toLowerCase();
  const values: string[] = [];
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== lower || v === undefined) continue;
    if (typeof v === "string") values.push(v);
    else values.push(...v);
  }
  return values;
}

/**
 * Extracts a Mapae token from an `Authorization` header (case-insensitive header and scheme).
 */
export function extractMapaeToken(
  headers: HeaderBag,
  scheme: string = "Mapae",
): string | undefined {
  const rawAuth = readHeader(headers, "authorization")[0];
  if (!rawAuth) {
    return undefined;
  }

  const spaceIdx = rawAuth.indexOf(" ");
  if (spaceIdx <= 0) {
    return undefined;
  }

  const actualScheme = rawAuth.slice(0, spaceIdx).trim();
  const token = rawAuth.slice(spaceIdx + 1).trim();
  if (actualScheme.toLowerCase() !== scheme.toLowerCase() || token.length === 0) {
    return undefined;
  }

  return token;
}

function configuredOrigins(origin: string | readonly string[]): string[] {
  const list = typeof origin === "string" ? [origin] : [...origin];
  if (list.length === 0) {
    throw new TypeError("verifyMapaeRequest: origin is required");
  }
  return list.map((o) => {
    let parsed: URL;
    try {
      parsed = new URL(o);
    } catch {
      throw new TypeError(`verifyMapaeRequest: origin must be an absolute URL, got ${o}`);
    }
    if (parsed.origin === "null") {
      throw new TypeError(`verifyMapaeRequest: origin must be http(s), got ${o}`);
    }
    return parsed.origin;
  });
}

/**
 * The request target's path and query exactly as the service will route on it. Absolute-form
 * targets are reduced to their path. Targets that URL parsing would rewrite (dot segments,
 * unescaped characters) are refused, so the proof covers the same path the router sees.
 */
function requestPathAndQuery(url: string): string {
  const target = url.split("#")[0];
  const raw = target.startsWith("/")
    ? target
    : target.replace(/^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*/, "");
  if (!raw.startsWith("/")) {
    throw new Error("Request target must be a path or an absolute URL");
  }
  const parsed = new URL(`http://request.invalid${raw}`);
  const normalized = `${parsed.pathname}${parsed.search}`;
  if (normalized !== raw) {
    throw new Error("Request target is not in normalized form");
  }
  return normalized;
}

/**
 * Verifies an incoming request's Mapae token against a public JWKS document and, when the token
 * is bound to an agent key, its single-use `Mapae-Proof`.
 */
export async function verifyMapaeRequest(
  request: MapaeHttpRequest,
  options: VerifyMapaeRequestOptions,
): Promise<VerifyMapaeRequestResult> {
  const origins = configuredOrigins(options.origin);
  const skew = options.maxProofSkewSeconds;
  if (
    (skew !== undefined && (!Number.isFinite(skew) || skew <= 0)) ||
    (options.now !== undefined && !Number.isFinite(options.now.getTime()))
  ) {
    throw new TypeError("verifyMapaeRequest: maxProofSkewSeconds must be positive and now finite");
  }
  const scheme = options.scheme ?? "Mapae";
  const token = extractMapaeToken(request.headers, scheme);
  if (!token) {
    return {
      valid: false,
      reason: "missing_token",
      detail: `Missing or invalid Authorization ${scheme} header`,
    };
  }
  const verified = await verifyMapaeToken(token, options);
  if (!verified.valid) {
    return verified;
  }

  if (!verified.claims.cnf) {
    if (options.requireBoundKey) {
      return { valid: false, reason: "key_not_bound", detail: "Mapae has no bound agent key" };
    }
    return { valid: true, claims: verified.claims, kid: verified.kid, proof: null };
  }

  const proofs = readHeader(request.headers, MAPAE_PROOF_HEADER);
  if (proofs.length > 1) {
    return { valid: false, reason: "invalid_proof", detail: "More than one proof header" };
  }
  let pathAndQuery: string;
  try {
    pathAndQuery = requestPathAndQuery(request.url);
  } catch (err) {
    return { valid: false, reason: "proof_mismatch", detail: (err as Error).message };
  }
  const result = await verifyMapaeProof({
    proof: proofs[0],
    token,
    claims: verified.claims,
    method: request.method,
    // Concatenate rather than resolve, so a path like `//host/x` cannot replace the origin.
    expectedUrls: origins.map((origin) => `${origin}${pathAndQuery}`),
    replayStore: options.replayStore,
    now: options.now,
    maxSkewSeconds: options.maxProofSkewSeconds,
  });
  if (!result.valid) {
    return result;
  }
  return { valid: true, claims: verified.claims, kid: verified.kid, proof: result.proof };
}

/** `WWW-Authenticate` value for a 401 answering a failed `verifyMapaeRequest`. */
export function mapaeAuthenticateHeader(
  result: Extract<VerifyMapaeRequestResult, { readonly valid: false }>,
  scheme: string = "Mapae",
): string {
  return `${scheme} error="${result.reason}"`;
}
