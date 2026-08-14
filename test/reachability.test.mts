/*
 * Dependency reachability test (pure; runs under tsx, no DB, no network). Proves the
 * honest dependency-USAGE labelling that the Layer 2 SCA and SBOM surfaces add:
 *   - import specifiers normalise to a package name (scoped, subpath, builtin, alias);
 *   - a static import scan extracts the imported package names from source;
 *   - each dependency gets exactly one honest label from the dependency tree + import
 *     scan: "direct, imported" / "transitive" / "present but not imported" /
 *     "reachability unknown" (the last for a non-npm ecosystem or an unreadable tree);
 *   - this is "is it even used", NOT an exploitability verdict (which is Layer 3);
 *   - the priority rank orders reachable findings ahead of transitive/unknown ones.
 */
import {
  packageOfImport,
  extractImports,
  buildReachabilityIndex,
  reachabilityRank,
} from "@/lib/agents/reachability";

const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

function main() {
  // 1) Import specifier -> package name.
  check(packageOfImport("react") === "react", "bare package name");
  check(packageOfImport("react-dom/client") === "react-dom", "subpath strips to package");
  check(packageOfImport("@radix-ui/react-tabs") === "@radix-ui/react-tabs", "scoped package kept whole");
  check(packageOfImport("@scope/pkg/sub/path") === "@scope/pkg", "scoped subpath strips to scope/pkg");
  check(packageOfImport("./local") === null, "relative path is not a dependency");
  check(packageOfImport("@/lib/x") === null, "app alias is not a dependency");
  check(packageOfImport("node:fs") === null, "explicit builtin is not a dependency");
  check(packageOfImport("fs") === null, "bare builtin is not a dependency");

  // 2) Import extraction across the static and dynamic forms.
  const src = `
    import React from "react";
    import { z } from "zod";
    export { a } from "./local";
    const p = require("lodash");
    const d = await import("@radix-ui/react-dialog");
    import "tailwindcss/tailwind.css";
  `;
  const imports = new Set(extractImports(src));
  check(imports.has("react") && imports.has("zod") && imports.has("lodash") && imports.has("@radix-ui/react-dialog") && imports.has("tailwindcss"), `extractImports missed a form: ${JSON.stringify([...imports])}`);
  check(!imports.has("./local"), "extractImports must drop relative paths");

  // 3) Classification from injected signals (no filesystem).
  const direct = new Set(["react", "zod", "lodash-unused"]);
  const imported = new Set(["react", "zod", "left-pad"]);
  const ix = buildReachabilityIndex("/tmp/does-not-matter", { direct, imported });
  check(ix.available, "an index built from a known direct set is available");
  check(ix.classify("react") === "direct, imported", `react should be direct, imported, got ${ix.classify("react")}`);
  check(ix.classify("lodash-unused") === "present but not imported", `a declared but unimported direct dep is present but not imported, got ${ix.classify("lodash-unused")}`);
  check(ix.classify("left-pad") === "transitive", `an imported package not declared direct is transitive here, got ${ix.classify("left-pad")}`);
  check(ix.classify("some-deep-dep") === "transitive", `an undeclared, unimported package is transitive, got ${ix.classify("some-deep-dep")}`);
  // A non-npm ecosystem (OS/Go/Python) is honestly "reachability unknown", never forced
  // into a direct/transitive bucket the JS import scan cannot speak to.
  check(ix.classify("openssl", false) === "reachability unknown", `a non-npm package must be reachability unknown, got ${ix.classify("openssl", false)}`);

  // 4) An unreadable dependency tree -> unavailable, every label unknown (no fabrication).
  const noTree = buildReachabilityIndex("/tmp/none", { direct: null });
  check(!noTree.available, "a null direct set means the index is unavailable");
  check(noTree.classify("react") === "reachability unknown", "with no tree, every label is reachability unknown");

  // 5) The split aggregates honestly.
  const split = ix.split([
    { name: "react", isNpm: true },
    { name: "zod", isNpm: true },
    { name: "lodash-unused", isNpm: true },
    { name: "some-deep-dep", isNpm: true },
    { name: "openssl", isNpm: false },
  ]);
  check(split.directImported === 2, `expected 2 direct+imported, got ${split.directImported}`);
  check(split.presentNotImported === 1, `expected 1 present-not-imported, got ${split.presentNotImported}`);
  check(split.transitive === 1, `expected 1 transitive, got ${split.transitive}`);
  check(split.unknown === 1, `expected 1 unknown (the non-npm), got ${split.unknown}`);

  // 6) Priority rank: reachable leads, unknown trails.
  check(reachabilityRank("direct, imported") < reachabilityRank("transitive"), "direct+imported outranks transitive");
  check(reachabilityRank("transitive") < reachabilityRank("reachability unknown"), "transitive outranks unknown");
  check(reachabilityRank("present but not imported") < reachabilityRank("transitive"), "present-but-not-imported outranks transitive");

  if (problems.length) {
    console.error(`REACHABILITY FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Reachability OK: import specifiers normalise to package names (scoped, subpath, builtin, alias), the import scan covers static and dynamic forms, each dependency gets one honest direct/transitive/imported label (non-npm and unreadable trees are reachability unknown, never fabricated), the split aggregates correctly, and the priority rank leads with reachable findings. This is dependency usage, not exploitability.");
}

main();
