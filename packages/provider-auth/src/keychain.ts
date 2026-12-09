import {
  isMapaeUsable,
  type CapabilityBinding,
  type CapabilityBindingStatus,
  type CapabilityProvider,
  type MapaeControlPlane,
  type ProvisionContext,
} from "@agent-mapae/core";
import { generateTotp, parseOtpAuthUri, type TotpAlgorithm } from "./totp.js";

export interface SecretVault {
  get(key: string): string | undefined | Promise<string | undefined>;
  set(key: string, value: string): void | Promise<void>;
  delete(key: string): void | Promise<void>;
  listPrefix(prefix: string): readonly string[] | Promise<readonly string[]>;
}

export class InMemorySecretVault implements SecretVault {
  private readonly secrets = new Map<string, string>();

  get(key: string): string | undefined {
    return this.secrets.get(key);
  }

  set(key: string, value: string): void {
    this.secrets.set(key, value);
  }

  delete(key: string): void {
    this.secrets.delete(key);
  }

  listPrefix(prefix: string): readonly string[] {
    return [...this.secrets.keys()].filter((k) => k.startsWith(prefix));
  }
}

export interface OtpChannel {
  fetchLatestCode(params: {
    readonly mapaeId: string;
    readonly channel: "email" | "sms";
    readonly senderHint?: string;
  }): Promise<string | undefined>;
}

interface StoredTotpConfig {
  readonly secret: string;
  readonly digits: number;
  readonly periodSeconds: number;
  readonly algorithm: TotpAlgorithm;
}

export class AgentKeychain {
  private readonly controlPlane: MapaeControlPlane;
  private readonly vault: SecretVault;

  constructor(controlPlane: MapaeControlPlane, vault: SecretVault = new InMemorySecretVault()) {
    this.controlPlane = controlPlane;
    this.vault = vault;
  }

  private assertUsable(mapaeId: string): void {
    const record = this.controlPlane.getMapae(mapaeId);
    if (!record) {
      throw new Error(`Mapae not found: ${mapaeId}`);
    }
    if (!isMapaeUsable(record)) {
      throw new Error(`Mapae ${mapaeId} is not usable (status=${record.status})`);
    }
  }

  async storeTotpSeed(mapaeId: string, service: string, secretOrOtpAuthUri: string): Promise<void> {
    this.assertUsable(mapaeId);
    const config: StoredTotpConfig = secretOrOtpAuthUri.startsWith("otpauth://")
      ? (() => {
          const parsed = parseOtpAuthUri(secretOrOtpAuthUri);
          return {
            secret: parsed.secret,
            digits: parsed.digits,
            periodSeconds: parsed.periodSeconds,
            algorithm: parsed.algorithm,
          };
        })()
      : {
          secret: secretOrOtpAuthUri,
          digits: 6,
          periodSeconds: 30,
          algorithm: "sha1",
        };

    await this.vault.set(`totp:${mapaeId}:${service}`, JSON.stringify(config));
  }

  async issueTotpCode(
    mapaeId: string,
    service: string,
    options: { readonly timestampMs?: number } = {},
  ): Promise<{ readonly code: string; readonly expiresInSeconds: number }> {
    this.assertUsable(mapaeId);
    const raw = await this.vault.get(`totp:${mapaeId}:${service}`);
    if (!raw) {
      throw new Error(`No TOTP seed stored for ${mapaeId}:${service}`);
    }
    const config = JSON.parse(raw) as StoredTotpConfig;
    return generateTotp(config.secret, {
      timestampMs: options.timestampMs,
      digits: config.digits,
      periodSeconds: config.periodSeconds,
      algorithm: config.algorithm,
    });
  }

  async storeCredential(mapaeId: string, service: string, secret: string): Promise<void> {
    this.assertUsable(mapaeId);
    await this.vault.set(`cred:${mapaeId}:${service}`, secret);
  }

  /**
   * Stores a credential during initial capability provisioning before the Mapae record is finalized.
   */
  async storeProvisionedCredential(
    mapaeId: string,
    service: string,
    secret: string,
  ): Promise<void> {
    const record = this.controlPlane.getMapae(mapaeId);
    if (record && (record.status === "suspended" || record.status === "revoked")) {
      throw new Error(`Mapae ${mapaeId} cannot accept credentials (status=${record.status})`);
    }
    await this.vault.set(`cred:${mapaeId}:${service}`, secret);
  }

  async getCredential(mapaeId: string, service: string): Promise<string | undefined> {
    this.assertUsable(mapaeId);
    return this.vault.get(`cred:${mapaeId}:${service}`);
  }

  /**
   * Reads a stored credential during kill-switch revocation even if the Mapae was suspended.
   */
  async getCredentialForRevocation(mapaeId: string, service: string): Promise<string | undefined> {
    return this.vault.get(`cred:${mapaeId}:${service}`);
  }

  async revokeAllForMapae(mapaeId: string): Promise<number> {
    const totpKeys = await this.vault.listPrefix(`totp:${mapaeId}:`);
    const credKeys = await this.vault.listPrefix(`cred:${mapaeId}:`);
    const all = [...totpKeys, ...credKeys];
    for (const key of all) {
      await this.vault.delete(key);
    }
    return all.length;
  }
}

export function createKeychainAuthProvider(
  keychain: AgentKeychain,
  options: { readonly providerId?: string } = {},
): CapabilityProvider {
  const providerId = options.providerId ?? "keychain";

  return {
    kind: "auth",
    providerId,

    async provision(context: ProvisionContext): Promise<CapabilityBinding> {
      return {
        kind: "auth",
        providerId,
        externalRef: `keychain:${context.identity.agentId}`,
        status: "active",
        updatedAt: new Date().toISOString(),
        metadata: {
          namespace: `agents/${context.identity.agentId}`,
          supportsTotp2fa: true,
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

    async revoke(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      const purgedCount = await keychain.revokeAllForMapae(mapaeId);
      return {
        ...binding,
        status: "revoked",
        updatedAt: new Date().toISOString(),
        metadata: {
          ...binding.metadata,
          purgedSecrets: purgedCount,
        },
      };
    },

    async getStatus(
      _mapaeId: string,
      binding: CapabilityBinding,
    ): Promise<CapabilityBindingStatus> {
      return binding.status;
    },
  };
}
