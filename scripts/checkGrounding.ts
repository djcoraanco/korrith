#!/usr/bin/env node
import path from "node:path";

// Usage: npx ts-node scripts/checkGrounding.ts <orgId>

async function main() {
  try {
    const orgId = process.argv[2] || process.env.ORG_ID;
    if (!orgId) {
      console.error(
        "Usage: ts-node scripts/checkGrounding.ts <orgId> (or set ORG_ID env)",
      );
      process.exit(2);
    }
    const modPath = path.join(
      process.cwd(),
      "korrith",
      "src",
      "lib",
      "argus",
      "grounding",
    );
    const grounding = await import(modPath);
    const violations = await grounding.dbGroundingViolations(orgId);
    if (!violations || violations.length === 0) {
      console.log(`No grounding violations for org ${orgId}`);
      process.exit(0);
    }
    console.log(
      `Found ${violations.length} grounding violations for org ${orgId}:`,
    );
    for (const v of violations) console.log(` - ${v}`);
    process.exit(1);
  } catch (e) {
    console.error("Error running grounding check:", e);
    process.exit(3);
  }
}

void main();
