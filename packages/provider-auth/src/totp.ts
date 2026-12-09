import { createHmac, timingSafeEqual } from "node:crypto";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export type TotpAlgorithm = "sha1" | "sha256";

export interface TotpOptions {
  readonly timestampMs?: number;
  readonly periodSeconds?: number;
  readonly digits?: number;
  readonly algorithm?: TotpAlgorithm;
}

export interface VerifyTotpOptions extends TotpOptions {
  readonly window?: number;
}

export interface ParsedOtpAuthUri {
  readonly secret: string;
  readonly issuer?: string;
  readonly label: string;
  readonly digits: number;
  readonly periodSeconds: number;
  readonly algorithm: TotpAlgorithm;
}

export function decodeBase32(input: string): Buffer {
  const normalized = input.replace(/[\s=]+/g, "").toUpperCase();
  if (normalized.length === 0) {
    throw new Error("Base32 secret must not be empty");
  }

  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (const char of normalized) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character: ${char}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return Buffer.from(bytes);
}

function validateTotpParams(digits: number, periodSeconds: number, window?: number): void {
  if (!Number.isInteger(digits) || digits < 6 || digits > 8) {
    throw new RangeError(`TOTP digits must be an integer between 6 and 8 (got ${digits})`);
  }
  if (!Number.isInteger(periodSeconds) || periodSeconds < 1 || periodSeconds > 300) {
    throw new RangeError(
      `TOTP periodSeconds must be an integer between 1 and 300 (got ${periodSeconds})`,
    );
  }
  if (window !== undefined && (!Number.isInteger(window) || window < 0 || window > 10)) {
    throw new RangeError(`TOTP window must be an integer between 0 and 10 (got ${window})`);
  }
}

/**
 * Generates an RFC 6238 TOTP code using Node.js built-in HMAC.
 */
export function generateTotp(
  secretBase32: string,
  options: TotpOptions = {},
): { readonly code: string; readonly expiresInSeconds: number } {
  const timestampMs = options.timestampMs ?? Date.now();
  const periodSeconds = options.periodSeconds ?? 30;
  const digits = options.digits ?? 6;
  const algorithm = options.algorithm ?? "sha1";
  validateTotpParams(digits, periodSeconds);

  const totalSeconds = Math.floor(timestampMs / 1000);
  const counter = Math.floor(totalSeconds / periodSeconds);
  const expiresInSeconds = periodSeconds - (totalSeconds % periodSeconds);

  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter));

  const key = decodeBase32(secretBase32);
  const digest = createHmac(algorithm, key).update(counterBuf).digest();

  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);

  const mod = 10 ** digits;
  const code = String(binary % mod).padStart(digits, "0");
  return { code, expiresInSeconds };
}

export function verifyTotp(
  secretBase32: string,
  code: string,
  options: VerifyTotpOptions = {},
): boolean {
  const timestampMs = options.timestampMs ?? Date.now();
  const periodSeconds = options.periodSeconds ?? 30;
  const digits = options.digits ?? 6;
  const window = options.window ?? 1;
  validateTotpParams(digits, periodSeconds, window);

  const codeBuf = Buffer.from(code, "utf8");
  for (let step = -window; step <= window; step += 1) {
    const candidate = generateTotp(secretBase32, {
      ...options,
      digits,
      periodSeconds,
      timestampMs: timestampMs + step * periodSeconds * 1000,
    });
    const candidateBuf = Buffer.from(candidate.code, "utf8");
    if (candidateBuf.length === codeBuf.length && timingSafeEqual(candidateBuf, codeBuf)) {
      return true;
    }
  }
  return false;
}

export function parseOtpAuthUri(uri: string): ParsedOtpAuthUri {
  const parsed = new URL(uri);
  if (parsed.protocol !== "otpauth:" || parsed.hostname !== "totp") {
    throw new Error("Only otpauth://totp/... URIs are supported");
  }

  const secret = parsed.searchParams.get("secret");
  if (!secret) {
    throw new Error("otpauth URI missing secret parameter");
  }

  const rawAlg = (parsed.searchParams.get("algorithm") ?? "SHA1").toLowerCase();
  if (rawAlg !== "sha1" && rawAlg !== "sha256") {
    throw new Error(`Unsupported TOTP algorithm: ${rawAlg}`);
  }

  const digits = Number(parsed.searchParams.get("digits") ?? "6");
  const periodSeconds = Number(parsed.searchParams.get("period") ?? "30");
  const issuer = parsed.searchParams.get("issuer") ?? undefined;
  const label = decodeURIComponent(parsed.pathname.replace(/^\/+/, ""));

  return {
    secret,
    issuer,
    label,
    digits,
    periodSeconds,
    algorithm: rawAlg,
  };
}
