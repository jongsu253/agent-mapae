#!/usr/bin/env node
import { runDemo } from "./demo.js";

const args = process.argv.slice(2);

if (args.includes("--help") || args.includes("-h")) {
  console.log("Usage: agent-mapae demo [--pqc]");
  process.exit(0);
}

const command = args.find((a) => !a.startsWith("-")) ?? "demo";
if (command !== "demo") {
  console.error(`Unknown command: ${command}`);
  console.error("Usage: agent-mapae demo [--pqc]");
  process.exit(1);
}

const pqc = args.includes("--pqc");
await runDemo({ pqc });
