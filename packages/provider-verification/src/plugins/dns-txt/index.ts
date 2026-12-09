import { resolveTxt as nodeResolveTxt } from "node:dns/promises";
import type {
  CapabilityBinding,
  CapabilityBindingStatus,
  CapabilityProvider,
  ProvisionContext,
} from "@agent-mapae/core";

export type ResolveTxtLike = (hostname: string) => Promise<string[][]>;

export interface DnsTxtVerificationProviderOptions {
  readonly recordPrefix?: string;
  readonly txtKey?: string;
  readonly providerId?: string;
  readonly resolveTxt?: ResolveTxtLike;
}

export function createDnsTxtVerificationProvider(
  options: DnsTxtVerificationProviderOptions = {},
): CapabilityProvider {
  const recordPrefix = options.recordPrefix ?? "_agent-mapae";
  const txtKey = options.txtKey ?? "mapae-org";
  const providerId = options.providerId ?? "dns-txt";
  const resolveTxt = options.resolveTxt ?? nodeResolveTxt;

  async function verifyDomainRecord(
    domain: string,
    organizationId: string,
  ): Promise<{ hostname: string; verifiedRecord: string }> {
    const hostname = `${recordPrefix}.${domain}`;
    const expected = `${txtKey}=${organizationId}`;
    const records = await resolveTxt(hostname);
    const flattened = records.map((chunks) => chunks.join(""));
    const match = flattened.find((entry) => entry.trim() === expected);
    if (!match) {
      throw new Error(`DNS TXT verification failed for ${hostname}: expected "${expected}"`);
    }
    return { hostname, verifiedRecord: match };
  }

  return {
    kind: "verification",
    providerId,

    async provision(context: ProvisionContext): Promise<CapabilityBinding> {
      const domain = context.identity.sponsor.domain;
      if (!domain) {
        throw new Error("DNS TXT verification requires identity.sponsor.domain");
      }

      const { organizationId } = context.identity.sponsor;
      const { hostname, verifiedRecord } = await verifyDomainRecord(domain, organizationId);

      return {
        kind: "verification",
        providerId,
        externalRef: hostname,
        status: "active",
        updatedAt: new Date().toISOString(),
        metadata: {
          hostname,
          domain,
          organizationId,
          verifiedRecord,
        },
      };
    },

    async suspend(_mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      return {
        ...binding,
        status: "suspended",
        updatedAt: new Date().toISOString(),
      };
    },

    async revoke(_mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      return {
        ...binding,
        status: "revoked",
        updatedAt: new Date().toISOString(),
      };
    },

    async getStatus(
      _mapaeId: string,
      binding: CapabilityBinding,
    ): Promise<CapabilityBindingStatus> {
      if (binding.status === "revoked" || binding.status === "suspended") {
        return binding.status;
      }

      const domain = typeof binding.metadata?.domain === "string" ? binding.metadata.domain : "";
      const orgId =
        typeof binding.metadata?.organizationId === "string"
          ? binding.metadata.organizationId
          : "";
      if (!domain || !orgId) {
        return binding.status;
      }

      try {
        await verifyDomainRecord(domain, orgId);
        return "active";
      } catch {
        return "failed";
      }
    },
  };
}
