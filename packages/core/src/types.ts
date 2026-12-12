export type CapabilityKind = "email" | "phone" | "auth" | "wallet" | "verification";

export type MapaeStatus =
  | "requested"
  | "provisioning"
  | "active"
  | "rotating"
  | "suspended"
  | "revoked";

export type CapabilityBindingStatus = "pending" | "active" | "suspended" | "failed" | "revoked";

export interface Sponsor {
  readonly organizationId: string;
  readonly sponsorId: string;
  readonly domain?: string;
}

export interface AgentIdentity {
  readonly agentId: string;
  readonly name: string;
  /**
   * Agent-held Ed25519 public key (`ed25519:<x>`), present only when the agent supplied it at issuance.
   * The issuer binds it into every token as the `cnf` claim.
   */
  readonly publicKey?: string;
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
  readonly error?: string;
}

export interface MapaeRecord {
  readonly mapaeId: string;
  readonly version: number;
  readonly identity: AgentIdentity;
  readonly status: MapaeStatus;
  readonly capabilities: Readonly<Partial<Record<CapabilityKind, CapabilityBinding>>>;
  readonly issuedAt: string;
  readonly updatedAt: string;
  readonly expiresAt?: string;
  readonly revokedAt?: string;
  readonly revocationReason?: string;
}

export type AuditAction =
  | "mapae.issued"
  | "mapae.reissued"
  | "mapae.suspended"
  | "mapae.resumed"
  | "mapae.revoked"
  | "mapae.revocation_retried"
  | "capability.provisioned"
  | "capability.failed"
  | "capability.suspended"
  | "capability.revoked"
  | "key.rotated";

export interface AuditEvent {
  readonly eventId: string;
  readonly mapaeId: string;
  readonly agentId: string;
  readonly action: AuditAction;
  readonly actorId: string;
  readonly timestamp: string;
  readonly detail?: Readonly<Record<string, unknown>>;
}

export interface CapabilitySummary {
  readonly total: number;
  readonly active: number;
  readonly pending: number;
  readonly failed: number;
  readonly suspended: number;
  readonly revoked: number;
}
