import type {
  CapabilityBinding,
  CapabilityKind,
  CapabilitySummary,
  MapaeRecord,
  MapaeStatus,
} from "./types.js";

export const ALLOWED_TRANSITIONS: Readonly<Record<MapaeStatus, readonly MapaeStatus[]>> = {
  requested: ["provisioning", "revoked"],
  provisioning: ["active", "suspended", "revoked"],
  active: ["rotating", "suspended", "revoked"],
  rotating: ["active", "suspended", "revoked"],
  suspended: ["active", "revoked"],
  revoked: [],
};

export class InvalidTransitionError extends Error {
  readonly from: MapaeStatus;
  readonly to: MapaeStatus;

  constructor(from: MapaeStatus, to: MapaeStatus) {
    super(`Invalid Mapae lifecycle transition: ${from} -> ${to}`);
    this.name = "InvalidTransitionError";
    this.from = from;
    this.to = to;
  }
}

export function canTransition(from: MapaeStatus, to: MapaeStatus): boolean {
  return ALLOWED_TRANSITIONS[from].includes(to);
}

export function assertTransition(from: MapaeStatus, to: MapaeStatus): void {
  if (!canTransition(from, to)) {
    throw new InvalidTransitionError(from, to);
  }
}

export function isMapaeExpired(record: MapaeRecord, now: Date = new Date()): boolean {
  if (!record.expiresAt) {
    return false;
  }
  return now.getTime() >= Date.parse(record.expiresAt);
}

export function isMapaeUsable(record: MapaeRecord, now: Date = new Date()): boolean {
  return record.status === "active" && !isMapaeExpired(record, now);
}

export function summarizeCapabilities(record: MapaeRecord): CapabilitySummary {
  const counts = {
    total: 0,
    active: 0,
    pending: 0,
    failed: 0,
    suspended: 0,
    revoked: 0,
  };

  for (const kind of Object.keys(record.capabilities) as CapabilityKind[]) {
    const binding: CapabilityBinding | undefined = record.capabilities[kind];
    if (!binding) {
      continue;
    }
    counts.total += 1;
    counts[binding.status] += 1;
  }

  return counts;
}
