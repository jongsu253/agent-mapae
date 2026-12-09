import { MapaeControlPlane, verifyMapaeToken, type SigningAlgorithm } from "@agent-mapae/core";
import { createSmtpImapEmailProvider } from "@agent-mapae/provider-email";
import { createMockProviderRegistry } from "@agent-mapae/providers-mock";

export interface RunDemoOptions {
  readonly pqc?: boolean;
  readonly write?: (line: string) => void;
}

export interface DemoSummary {
  readonly initialAlgorithm: SigningAlgorithm;
  readonly rotatedAlgorithm: SigningAlgorithm;
  readonly agentId: string;
  readonly mapaeId: string;
  readonly emailAddress: string;
  readonly initialTokenBytes: number;
  readonly rotatedTokenBytes: number;
  readonly reissuedVersion: number;
  readonly postRevokeReason: string;
  readonly auditEventCount: number;
}

export async function runDemo(options: RunDemoOptions = {}): Promise<DemoSummary> {
  const log = options.write ?? ((line: string) => console.log(line));
  const initialAlgorithm: SigningAlgorithm = options.pqc ? "ML-DSA-65" : "EdDSA";

  const registry = createMockProviderRegistry();
  const cp = new MapaeControlPlane({
    issuer: "https://mapae.example.org",
    providers: registry,
    signingAlgorithm: initialAlgorithm,
  });

  log(`=== agent-mapae quickstart demo (${initialAlgorithm}) ===`);

  // 1. Issue
  const issued = await cp.issue({
    name: "Zero",
    sponsor: {
      organizationId: "org_acme",
      sponsorId: "usr_alice",
      domain: "acme.example",
    },
    actorId: "usr_alice",
    capabilities: ["email", "phone", "auth", "wallet", "verification"],
    capabilityConfigs: {
      wallet: { budgetUsd: 250 },
    },
  });

  const emailAddress = issued.record.capabilities.email?.externalRef ?? "";
  const initialTokenBytes = Buffer.byteLength(issued.token, "utf8");
  log(
    `[1/5] Issued Mapae ${issued.record.mapaeId} for ${issued.record.identity.agentId} (${emailAddress}) [${initialTokenBytes} bytes]`,
  );

  // 2. Offline Verify
  const jwks = cp.getJwks();
  const offline = await verifyMapaeToken(issued.token, {
    jwks,
    expectedIssuer: "https://mapae.example.org",
  });
  if (!offline.valid) {
    throw new Error(`Offline verification failed unexpectedly: ${offline.reason}`);
  }
  log(
    `[2/5] Offline JWKS verify OK (kid=${offline.kid}, kty=${jwks.keys[0].kty}, sub=${offline.claims.sub})`,
  );

  // 3. Provider Swap & Reissue
  registry.replace(
    createSmtpImapEmailProvider({
      smtp: { host: "smtp.acme.example", port: 587 },
      imap: { host: "imap.acme.example", port: 993 },
    }),
  );
  const reissued = await cp.reissue(issued.record.mapaeId, {
    actorId: "usr_alice",
    replaceCapabilities: ["email"],
  });
  log(
    `[3/5] Swapped email provider -> ${reissued.record.capabilities.email?.providerId} (v${reissued.record.version}, agentId=${reissued.record.identity.agentId}, address=${reissued.record.capabilities.email?.externalRef})`,
  );

  // 4. Signing Key Rotation (demonstrating live EdDSA -> ML-DSA-65 upgrade when starting on EdDSA)
  const rotatedAlgorithm: SigningAlgorithm = "ML-DSA-65";
  const rotatedKey = cp.rotateSigningKey("usr_alice", rotatedAlgorithm);
  const oldStillValid = await verifyMapaeToken(reissued.token, { jwks: cp.getJwks() });
  if (!oldStillValid.valid) {
    throw new Error(`Grace-period token verification failed: ${oldStillValid.reason}`);
  }
  const rotatedIssue = await cp.reissue(issued.record.mapaeId, { actorId: "usr_alice" });
  const rotatedTokenBytes = Buffer.byteLength(rotatedIssue.token, "utf8");
  log(
    `[4/5] Rotated signing key -> ${rotatedKey.kid} (${rotatedAlgorithm}, ${rotatedTokenBytes} bytes); previous token still valid via JWKS`,
  );

  // 5. Kill-Switch Revoke
  const revoked = await cp.revoke(issued.record.mapaeId, {
    actorId: "usr_alice",
    reason: "demo complete",
  });
  const postRevoke = await cp.verify(rotatedIssue.token);
  if (postRevoke.valid) {
    throw new Error("Expected token verification to fail after revoke");
  }
  log(
    `[5/5] Kill-switch revoked (${revoked.record.status}) -> verify() rejected with reason="${postRevoke.reason}"`,
  );

  const auditEvents = cp.getAuditLog(issued.record.mapaeId);
  log(
    `Audit trail (${auditEvents.length} events): ${auditEvents.map((e) => e.action).join(" -> ")}`,
  );

  return {
    initialAlgorithm,
    rotatedAlgorithm,
    agentId: issued.record.identity.agentId,
    mapaeId: issued.record.mapaeId,
    emailAddress,
    initialTokenBytes,
    rotatedTokenBytes,
    reissuedVersion: rotatedIssue.record.version,
    postRevokeReason: postRevoke.reason,
    auditEventCount: auditEvents.length,
  };
}
