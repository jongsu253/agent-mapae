// Only these errors are safe to include in the binding and audit log.
export class RevocationError extends Error {
  constructor(
    message: string,
    readonly transient = false,
  ) {
    super(message);
  }
}

export function requireRevocationToken(token: string | undefined): asserts token is string {
  if (!token) {
    throw new RevocationError("Revocation token unavailable. Manual verification required.");
  }
}

export async function requestRevocation(
  fetchFn: typeof globalThis.fetch,
  url: string,
  init: RequestInit,
  alreadyRevoked: readonly number[] = [],
): Promise<Response> {
  let response: Response;
  try {
    response = await fetchFn(url, init);
  } catch (error) {
    throw new RevocationError(
      "Remote revocation request failed",
      !(error instanceof Error && error.name === "AbortError"),
    );
  }
  if (response.ok || alreadyRevoked.includes(response.status)) return response;

  // Response bodies, reason phrases and thrown transport errors may echo credentials.
  const { status, headers } = response;
  void response.body?.cancel().catch(() => {});
  const transient = [408, 429, 500, 502, 503, 504].includes(status) && !headers.has("retry-after");
  throw new RevocationError(`Remote revocation failed (HTTP ${status})`, transient);
}
