import { requestRevocation, requireRevocationToken } from "../../revocation.js";
import { createSign } from "node:crypto";
import { readHttpError, type FetchLike, type ServiceAccountConnector } from "../../connector.js";

export function createGoogleServiceAccountConnector(options: {
  readonly clientEmail: string;
  readonly privateKeyPem: string;
  readonly scopes: readonly string[];
  readonly tokenUrl?: string;
  readonly revokeUrl?: string;
  readonly fetch?: FetchLike;
}): ServiceAccountConnector {
  const tokenUrl = options.tokenUrl ?? "https://oauth2.googleapis.com/token";
  const revokeUrl = options.revokeUrl ?? "https://oauth2.googleapis.com/revoke";
  const fetchFn = options.fetch ?? globalThis.fetch;

  function buildJwtAssertion(): string {
    const now = Math.floor(Date.now() / 1000);
    const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
    const payload = Buffer.from(
      JSON.stringify({
        iss: options.clientEmail,
        scope: options.scopes.join(" "),
        aud: tokenUrl,
        iat: now,
        exp: now + 3600,
      }),
    ).toString("base64url");
    const signingInput = `${header}.${payload}`;
    const signature = createSign("RSA-SHA256")
      .update(signingInput)
      .sign(options.privateKeyPem)
      .toString("base64url");
    return `${signingInput}.${signature}`;
  }

  return {
    service: "google",
    revocation: "token",
    async connect() {
      const form = new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion: buildJwtAssertion(),
      });
      const res = await fetchFn(tokenUrl, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      });
      if (!res.ok) {
        throw new Error(`Google Service Account token failed: ${await readHttpError(res)}`);
      }
      const data = (await res.json()) as { access_token?: string };
      if (!data.access_token) {
        throw new Error("Google OAuth response missing access_token");
      }
      return {
        externalRef: `google:${options.clientEmail}`,
        secret: data.access_token,
        metadata: { clientEmail: options.clientEmail, scopes: options.scopes },
      };
    },
    async verify(binding, storedSecret) {
      return storedSecret ? binding.status : "revoked";
    },
    async revoke(_binding, storedSecret) {
      requireRevocationToken(storedSecret);
      const form = new URLSearchParams({ token: storedSecret });
      await requestRevocation(
        fetchFn,
        revokeUrl,
        {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: form.toString(),
        },
        [400],
      );
    },
  };
}
