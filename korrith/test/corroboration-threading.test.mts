/*
 * Read-time corroboration threading -- honesty locks (Stage 3) for the loader (c819f15) and the provenance
 * line (2c0e411). Pure over the exported classifier (assessEvidence), the read helper (effectiveSeverityRead)
 * and the provenance text (severityProvenance), plus structural source grep-locks. No DB.
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness: `npx tsx test/corroboration-threading.test.mts`.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import type { Severity } from "@prisma/client";

import { effectiveSeverityRead } from "@/lib/argus/evidence-invariant";
import { assessEvidence } from "@/lib/argus/corroboration";
import { severityProvenance } from "@/lib/argus/severity-provenance";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const src = (p: string) => readFileSync(join(process.cwd(), p), "utf8");

const noCtx = { inPath: new Set<string>(), exploited: new Set<string>(), kevAvailable: true };

function main() {
  // ===== 2. UNKNOWN NEVER CAPS =====
  const unk1 = effectiveSeverityRead({ severity: "critical" }, { tier: "unknown", reason: "kev-unavailable" });
  assert(unk1.kind === "raw-unknown" && unk1.severity === "critical", "2a: unknown(kev-unavailable) -> raw-unknown, the raw critical is PRESERVED (never capped)");
  const unk2 = effectiveSeverityRead({ severity: "critical" }, { tier: "unknown", reason: "reachability-undeterminable" });
  assert(unk2.kind === "raw-unknown" && unk2.severity === "critical", "2b: unknown(reachability-undeterminable) -> raw-unknown, the raw critical is PRESERVED");
  // Structurally distinct from detected: the raw-unknown path brands via `as RawUnknownSeverity` and NEVER
  // routes through earnSeverity (the tier cap); a detected critical is a different kind AND a capped value.
  const inv = src("src/lib/argus/evidence-invariant.ts");
  assert(/kind: "raw-unknown"[^;]*as RawUnknownSeverity/.test(inv), "2c: the unknown path brands via `as RawUnknownSeverity` (a brand DISTINCT from EarnedSeverity), never earnSeverity");
  const det = effectiveSeverityRead({ severity: "critical" }, { tier: "detected" });
  assert(unk1.kind !== det.kind && unk1.severity !== det.severity, "2d: unknown(raw critical) is distinct from detected(critical->medium) in BOTH kind and value -- unknown is never conflated with detected");

  // ===== 3. PROVEN SURVIVES UNKNOWN CORROBORATION =====
  const proven = assessEvidence({ id: "f", validationStatus: "confirmed_live", entityType: "host", hasCve: true }, { inPath: new Set(), exploited: new Set(), kevAvailable: false });
  assert(proven.tier === "proven", "3a: confirmed_live -> proven EVEN with KEV unavailable + not reachable (proven read standalone and FIRST)");
  const provenEff = effectiveSeverityRead({ severity: "critical" }, proven);
  assert(provenEff.kind === "earned" && provenEff.severity === "critical", "3b: a proven critical STAYS critical under unknown corroboration (never suppressed)");

  // ===== 4. ONLY A REAL DETERMINATION CAPS =====
  const detected = assessEvidence({ id: "f", validationStatus: null, entityType: "site", hasCve: true }, { ...noCtx, exploited: new Set() });
  assert(detected.tier === "detected", "4a: KEV available + looked up + not exploited (site, not corroborated) -> detected (a REAL determination)");
  const detectedEff = effectiveSeverityRead({ severity: "critical" }, detected);
  assert(detectedEff.kind === "earned" && detectedEff.severity === "medium", "4b: a DETERMINED-detected critical DOES cap to medium");
  assert(detectedEff.severity === "medium" && unk1.severity === "critical", "4c: same raw critical -- determined-detected caps to MEDIUM, unknown PRESERVES critical (the load-bearing distinction)");

  // ===== 5. THE LOADER'S UNKNOWN SOURCES (+ the site shortcut) =====
  const ku = assessEvidence({ id: "f", validationStatus: null, entityType: "site", hasCve: true }, { inPath: new Set(), exploited: new Set(), kevAvailable: false });
  assert(ku.tier === "unknown" && ku.reason === "kev-unavailable", "5a: has a CVE but the KEV catalog is unavailable -> unknown(kev-unavailable) (could not rule out exploitation)");
  const ru = assessEvidence({ id: "f", validationStatus: null, entityType: "host", hasCve: true }, { inPath: new Set(), exploited: new Set(["f"]), kevAvailable: true });
  assert(ru.tier === "unknown" && ru.reason === "reachability-undeterminable", "5b: an actively-exploited HOST finding with no exposure data -> unknown(reachability-undeterminable)");
  const site = assessEvidence({ id: "f", validationStatus: null, entityType: "site", hasCve: true }, { inPath: new Set(), exploited: new Set(["f"]), kevAvailable: true });
  assert(site.tier === "corroborated", "5c: an actively-exploited outside-in SITE finding uses the sound reachable shortcut -> corroborated (NOT unknown)");
  const hostPath = assessEvidence({ id: "f", validationStatus: null, entityType: "host", hasCve: true }, { inPath: new Set(["f"]), exploited: new Set(["f"]), kevAvailable: true });
  assert(hostPath.tier === "corroborated", "5d: an actively-exploited HOST finding ON a real exposure-graph path -> corroborated (graph reachability -- why the full graph is needed, Fix B)");

  // ===== 5e. NON-APPLICABLE != ABSENT (the over-capping regression fix) =====
  // A finding with NO CVE can never match the CVE-keyed exploited lookup, so its exploitation is UNDETERMINABLE,
  // NOT "determined not exploited". It resolves unknown(exploitation-undeterminable) and PRESERVES raw -- never
  // an over-capped detected. (This is the estate over-capping bug: exposed-service / misconfig findings.)
  const nonCve = assessEvidence({ id: "f", validationStatus: null, entityType: "site", hasCve: false }, { inPath: new Set(), exploited: new Set(), kevAvailable: true });
  assert(nonCve.tier === "unknown" && nonCve.reason === "exploitation-undeterminable", "5e: a non-CVE finding (KEV catalog UP, but no CVE to check) -> unknown(exploitation-undeterminable), NEVER detected");
  const nonCveEff = effectiveSeverityRead({ severity: "critical" }, nonCve);
  assert(nonCveEff.kind === "raw-unknown" && nonCveEff.severity === "critical", "5f: a non-CVE critical PRESERVES the raw critical (never over-capped to medium)");
  // Contrast: a CVE-keyed finding, catalog consulted, not exploited -> a REAL determination -> detected -> caps.
  const cveDetected = assessEvidence({ id: "f", validationStatus: null, entityType: "site", hasCve: true }, { inPath: new Set(), exploited: new Set(), kevAvailable: true });
  assert(cveDetected.tier === "detected", "5g: a CVE-keyed finding, KEV consulted + not exploited -> detected (a real determination), distinct from the non-CVE undeterminable case");
  assert(effectiveSeverityRead({ severity: "critical" }, cveDetected).severity === "medium" && nonCveEff.severity === "critical", "5h: same raw critical -- CVE-keyed-not-exploited CAPS to medium; non-CVE undeterminable PRESERVES critical");

  // ===== 6. NO N+1 / GRAPH BUILT ONCE (structural) =====
  const corr = src("src/lib/argus/corroboration.ts");
  const loopLine = corr.split("\n").find((l) => l.includes("for (const r of rows)")) ?? "";
  assert(loopLine.includes("assessEvidence") && !/prisma\./.test(loopLine), "6a: the per-finding loop calls only the PURE assessEvidence -- no prisma query per finding (no N+1)");
  assert(/Promise\.all\(\[/.test(corr) && ["buildExposureGraph", "matchKevToFindings", "exploitedNowForScope", "kevEntry.count"].every((e) => corr.includes(e)), "6b: corroborationForScope batches a FIXED set of engines in one Promise.all (bounded queries, not O(N))");
  for (const f of ["src/components/cyber/client-cyber.tsx", "src/components/cyber/estate-cyber.tsx"]) {
    const body = src(f);
    assert(/corr\.graph/.test(body) && !/buildExposureGraph/.test(body), `6c: ${f} REUSES corr.graph and does NOT call buildExposureGraph (the graph is built once)`);
  }

  // ===== 7. PROVENANCE TEXT (pure severityProvenance) =====
  const cappedEff = effectiveSeverityRead({ severity: "critical" }, { tier: "detected" }); // critical -> medium
  const cappedText = severityProvenance("critical", cappedEff);
  assert(cappedText != null && cappedText.includes("critical") && cappedText.includes("medium"), "7a: capped variant NAMES the raw (critical) and the shown (medium) severity");
  const unkText = severityProvenance("critical", unk1, { full: true });
  assert(unkText != null && unkText.includes("unknown") && unkText.includes("KEV catalog") && unkText.includes("uncapped"), "7b: unknown variant names the reason and reads uncapped/honest-unavailable");
  assert(unkText != null && !/->\s*shown/.test(unkText), "7c: the unknown variant does NOT assert a cap/determination (no '-> shown')");
  const provenText = severityProvenance("critical", provenEff);
  assert(provenText != null && provenText.includes("validated"), "7d: earned(proven) variant STATES the earning (validated)");
  const corrText = severityProvenance("critical", effectiveSeverityRead({ severity: "critical" }, { tier: "corroborated" }));
  assert(corrText != null && corrText.includes("corroborated"), "7e: earned(corroborated) variant states the earning (corroborated)");
  const lowDetected = effectiveSeverityRead({ severity: "low" }, { tier: "detected" }); // low -> low (no cap)
  assert(severityProvenance("low", lowDetected) === null, "7f: a detected finding its tier does NOT cap (low) returns NULL -- no noisy line");
  const undetEff = effectiveSeverityRead({ severity: "critical" }, { tier: "unknown", reason: "exploitation-undeterminable" });
  const undetText = severityProvenance("critical", undetEff);
  assert(undetText != null && undetText.includes("no CVE") && undetText.includes("uncapped") && !/->\s*shown/.test(undetText), "7g: exploitation-undeterminable provenance names the no-CVE reason + reads uncapped, never a determination");
  // Fix A lock: NO em/en dash in ANY returned provenance string.
  const allTexts = [
    cappedText, severityProvenance("critical", cappedEff, { full: true }),
    unkText, severityProvenance("critical", unk1),
    provenText, severityProvenance("critical", provenEff, { full: true }),
    corrText, severityProvenance("critical", effectiveSeverityRead({ severity: "critical" }, { tier: "corroborated" }), { full: true }),
    undetText, severityProvenance("critical", undetEff, { full: true }),
  ].filter((t): t is string => t != null);
  for (const t of allTexts) assert(!/[—–]/.test(t), `7h: no em/en dash in provenance text (locks Fix A): ${JSON.stringify(t)}`);

  console.log(`\nCORROBORATION THREADING OK: ${passed} checks passed`);
  process.exit(0);
}

try {
  main();
} catch (e) {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  process.exit(1);
}
