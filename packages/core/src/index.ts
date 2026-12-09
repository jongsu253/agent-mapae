export type CapabilityKind = "email" | "phone" | "auth" | "wallet" | "verification";

export type MapaeStatus =
  | "requested"
  | "provisioning"
  | "active"
  | "rotating"
  | "suspended"
  | "revoked";

export type CapabilityBindingStatus =
  | "pending"
  | "active"
  | "suspended"
  | "failed"
  | "revoked";

export interface Sponsor {
  readonly organizationId: string;
  readonly sponsorId: string;
  readonly domain?: string;
}

export interface AgentIdentity {
  readonly agentId: string;
  readonly name: string;
  readonly publicKey: string;
  readonly sponsor: Sponsor;
  readonly createdAt: string;
}

export interface CapabilityBinding {
  readonly kind: CapabilityKind;
  readonly providerId: string;
  readonly externalRef?: string;
  readonly status: CapabilityBindingStatus;
  readonly updatedAt: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface MapaeRecord {
  readonly mapaeId: string;
  readonly version: number;
  readonly identity: AgentIdentity;
  readonly status: MapaeStatus;
  readonly capabilities: Readonly<Partial<Record<CapabilityKind, CapabilityBinding>>>;
  readonly issuedAt: string;
  readonly expiresAt?: string;
}

export interface AuditEvent {
  readonly eventId: string;
  readonly mapaeId: string;
  readonly agentId: string;
  readonly action: string;
  readonly actorId: string;
  readonly timestamp: string;
  readonly detail?: Readonly<Record<string, unknown>>;
}

export interface ProvisionContext {
  readonly mapaeId: string;
  readonly identity: AgentIdentity;
  readonly config?: Readonly<Record<string, unknown>>;
}

export interface CapabilityProvider {
  readonly kind: CapabilityKind;
  readonly providerId: string;
  provision(context: ProvisionContext): Promise<CapabilityBinding>;
  suspend(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding>;
  revoke(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding>;
  getStatus(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBindingStatus>;
}

/**
 * Returns whether a Mapae record is currently active and usable.
 */
export function isMapaeUsable(record: MapaeRecord): boolean {
  return record.status === "active";
}
