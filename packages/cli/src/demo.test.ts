import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { runDemo } from "./demo.js";

describe("agent-mapae quickstart demo", () => {
  it("runs the default EdDSA demo end-to-end", async () => {
    const lines: string[] = [];
    const summary = await runDemo({ pqc: false, write: (line) => lines.push(line) });

    assert.equal(summary.initialAlgorithm, "EdDSA");
    assert.equal(summary.rotatedAlgorithm, "ML-DSA-65");
    assert.equal(summary.emailAddress, "zero@agents.acme.example");
    assert.equal(summary.reissuedVersion, 3);
    assert.equal(summary.postRevokeReason, "revoked");
    assert.ok(summary.rotatedTokenBytes > summary.initialTokenBytes);
    assert.ok(summary.auditEventCount >= 5);
    assert.ok(lines.some((l) => l.includes("[5/5]")));
  });

  it("runs the ML-DSA-65 PQC demo end-to-end", async () => {
    const lines: string[] = [];
    const summary = await runDemo({ pqc: true, write: (line) => lines.push(line) });

    assert.equal(summary.initialAlgorithm, "ML-DSA-65");
    assert.equal(summary.postRevokeReason, "revoked");
    assert.ok(summary.initialTokenBytes > 3000);
    assert.ok(lines.some((l) => l.includes("kty=AKP")));
  });
});
