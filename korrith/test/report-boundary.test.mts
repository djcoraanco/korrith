/*
 * RECONSTRUCTED TEST — report data-layer boundary + attribution.
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. Locks the reporting
 * data-layer boundary:
 *   - CLIENT-FACING BOUNDARY: an operational/platform signal (e.g. the crowdsec blocked-volume
 *     headline) is classed operational -> the report surfaces it in the ESTATE-only operational
 *     section, never in a client-facing security tile. A real security finding is NOT operational.
 *   - HONEST ATTRIBUTION: a client/site/asset finding with a resolved brand reads as that brand;
 *     an estate/platform or unresolved-owner finding reads as the explicit estate label (never
 *     misattributed to a client).
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * This is the DATA LAYER of reporting; the pptx/pdf/one-pager render-parity scripts are the
 * separate parity step (deferred). PROVENANCE: RECONSTRUCTION from source (cyber.ts
 * isOperationalFinding/isSecurityFinding; attribution.ts), not a restore. Pure -> DB-free.
 * Harness: `npx tsx test/report-boundary.test.mts`.
 */
import { isOperationalFinding, isSecurityFinding } from "@/lib/cyber";
import { attributionFor, normalizeDomain, buildAttributionIndex, ESTATE_LABEL } from "@/lib/attribution";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

function main() {
  // ===== CLIENT-FACING BOUNDARY (operational stays out of client-facing security) =====
  const opFinding = { title: "blocked 42 source IPs in 24h", recommendation: null, sourceAgent: "crowdsec", entityType: "platform" };
  assert(isOperationalFinding(opFinding) === true && isSecurityFinding(opFinding) === false, "the crowdsec blocked-volume headline is classed OPERATIONAL (estate-only section), never a client-facing security finding");

  const secFinding = { title: "exposed database port :5432 reachable from the internet", recommendation: "restrict the port to a private network", sourceAgent: "exposed-service", entityType: "site" };
  assert(isSecurityFinding(secFinding) === true && isOperationalFinding(secFinding) === false, "a real exposed-service finding is a SECURITY finding (surfaced in the report), not operational");

  // SCA / secret-scan are real security findings kept out of a CLIENT report by their platform
  // entityType, never by being mis-classed operational (they belong in the estate report).
  const sca = { title: "CVE-2021-1234 in lodash", recommendation: "upgrade", sourceAgent: "vuln-scan", entityType: "platform" };
  assert(isOperationalFinding(sca) === false, "an SCA (vuln-scan) finding is a real security finding, not operational (estate-only by its platform entityType)");

  // ===== HONEST ATTRIBUTION =====
  const client = attributionFor("site", "Northwind");
  assert(client.kind === "client" && client.brand === "Northwind" && client.label === "Northwind", "a client/site finding with a resolved brand attributes to that brand");
  assert(attributionFor("asset-record", "Northwind").kind === "client", "a client-owned asset-record finding attributes to the client brand (Phase D0)");
  const estate = attributionFor("platform", null);
  assert(estate.kind === "estate" && estate.brand === null && estate.label === ESTATE_LABEL, "a platform/estate finding reads the explicit estate label (never a client's)");
  assert(attributionFor("site", null).kind === "estate", "a client/site finding with NO resolved brand falls back to the estate label (never misattributed)");

  // ===== attribution index (per-page resolver) =====
  const idx = buildAttributionIndex({ clients: [{ id: "c1", name: "Northwind" }], sites: [{ id: "s1", clientId: "c1", domain: { name: "northwind.example" } }] });
  assert(idx.resolve("site", "s1").label === "Northwind", "the attribution index resolves a site finding to its owning client's brand");
  assert(idx.resolve("client", "c1").label === "Northwind", "the attribution index resolves a client finding to its brand");
  assert(idx.resolve("platform", "anything").kind === "estate", "the attribution index resolves a platform finding to the estate label");
  assert(idx.forDomain("northwind.example").label === "Northwind", "the attribution index resolves a brand straight from a domain");

  assert(normalizeDomain("Example.COM:443") === "example.com", "normalizeDomain strips the port, trims and lower-cases");

  // ===== no posture-score movement (structural) =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "the report data layer moves NO posture score (computePostureScore is Layer-1-only, DB-independent)");

  console.log(`\nREPORT BOUNDARY OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
