import { verifyMapaeToken, type VerifyMapaeOptions, type VerifyMapaeResult } from "./crypto.js";

export type FetchLike = typeof globalThis.fetch;

export interface MapaeFetchOptions {
  readonly getToken: () => string | Promise<string>;
  readonly scheme?: string;
  readonly allowedOrigins?: readonly string[];
  readonly fetch?: FetchLike;
}

export type HeaderBag = Headers | Readonly<Record<string, string | readonly string[] | undefined>>;

export type VerifyMapaeRequestResult =
  | VerifyMapaeResult
  | { readonly valid: false; readonly reason: "missing_token"; readonly detail: string };

/**
 * Wraps fetch to attach an `Authorization: Mapae <token>` header without exposing raw tokens to prompts.
 */
export function createMapaeFetch(options: MapaeFetchOptions): FetchLike {
  const scheme = options.scheme ?? "Mapae";
  const fetchFn = options.fetch ?? globalThis.fetch;

  return async (input, init) => {
    if (options.allowedOrigins) {
      const rawUrl =
        input instanceof Request ? input.url : input instanceof URL ? input.href : String(input);
      const parsed = new URL(rawUrl);
      if (!options.allowedOrigins.includes(parsed.origin)) {
        throw new Error(`Refusing to send Mapae token to disallowed origin: ${parsed.origin}`);
      }
    }

    const token = await options.getToken();
    const headers = new Headers(input instanceof Request ? input.headers : undefined);
    if (init?.headers) {
      new Headers(init.headers).forEach((value, key) => {
        headers.set(key, value);
      });
    }
    headers.set("Authorization", `${scheme} ${token}`);
    return fetchFn(input, { ...init, headers });
  };
}

/**
 * Extracts a Mapae token from an `Authorization` header (case-insensitive header and scheme).
 */
export function extractMapaeToken(
  headers: HeaderBag,
  scheme: string = "Mapae",
): string | undefined {
  let rawAuth: string | undefined;

  if (headers instanceof Headers) {
    rawAuth = headers.get("authorization") ?? undefined;
  } else {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === "authorization") {
        rawAuth = Array.isArray(v) ? v[0] : (v as string | undefined);
        break;
      }
    }
  }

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

/**
 * Verifies an incoming HTTP request's Mapae token against a public JWKS document.
 */
export async function verifyMapaeRequest(
  headers: HeaderBag,
  options: VerifyMapaeOptions & { readonly scheme?: string },
): Promise<VerifyMapaeRequestResult> {
  const token = extractMapaeToken(headers, options.scheme ?? "Mapae");
  if (!token) {
    return {
      valid: false,
      reason: "missing_token",
      detail: `Missing or invalid Authorization ${options.scheme ?? "Mapae"} header`,
    };
  }
  return verifyMapaeToken(token, options);
}
