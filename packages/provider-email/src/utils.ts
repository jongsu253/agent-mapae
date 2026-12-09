export type FetchLike = typeof globalThis.fetch;

export function slugifyAgentName(name: string): string {
  const cleaned = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return cleaned || "agent";
}

export function resolveAgentDomain(explicitDomain?: string, sponsorDomain?: string): string {
  if (explicitDomain) {
    return explicitDomain;
  }
  if (sponsorDomain) {
    return `agents.${sponsorDomain}`;
  }
  throw new Error("Email provider requires an explicit domain or identity.sponsor.domain");
}

export async function readErrorDetail(res: Response): Promise<string> {
  try {
    const text = await res.text();
    return text ? `${res.status} ${res.statusText}: ${text}` : `${res.status} ${res.statusText}`;
  } catch {
    return `${res.status} ${res.statusText}`;
  }
}
