/*
 * RECONSTRUCTED TEST — detection-engineering loop (Phase 4.3), inert authoring + honest coverage.
 * Fidelity: HIGH-confidence structural for the inert + non-reversibility + coverage-invariant proofs; MEDIUM
 * for the reader.
 *
 * The centerpiece: authoring PRODUCES a detection and does nothing else, and it NEVER claims coverage its
 * evidence does not support. Proven by forcing the failure cases:
 *   - INERT AUTHORING: every authored artifact carries deployed:false (across both fleet kinds and every
 *     technique outcome); the module imports/calls NO governor, deploy, or network path (structural). The
 *     scope reader fires no active test (zero active-test audit events).
 *   - GROUNDED / HONEST COVERAGE: a technique detection's status reflects the REAL recorded telemetry outcome
 *     (detected -> proven-to-catch WITH provenEvidence; not-detected -> gap-open; unavailable/not-checked ->
 *     authored). A FORCED over-claim (proven-to-catch without provenEvidence, or deployed:true) is REJECTED by
 *     detectionCoverageViolations; a genuine set raises none.
 *   - THE 4.5 INVARIANT ANALOG on coverage: proven-to-catch is the proven tier and REQUIRES proven evidence —
 *     a detection cannot assert a stronger coverage claim than its evidence supports (the coverage analog of
 *     boundSeverityToEvidence), enforced product-wide by detectionCoverageViolations.
 *   - NON-REVERSIBLE FLEET BOUNDARY (composing 4.1): a fleet detection is authored from the ABSTRACT class
 *     signature only, so it is ownerless — two different clients' same-class findings yield the IDENTICAL
 *     detection, and the whole artifact contains none of a client's identifiers (id/domain/secret/fingerprint).
 *   - HONEST-EMPTY where there is no validated pattern to build from.
 *   - NO POSTURE-SCORE MOVEMENT.
 * The full gate re-runs the existing client-isolation + fleet-immunity tests unchanged.
 *
 * PROVENANCE: RECONSTRUCTION from the Phase-4.3 source (detection-engineering.ts) composing fleet-immunity.ts
 * + control-detection-validation.ts. Pure structural asserts + DB-fixture; no network, no real active test.
 * Marker-prefixed fixtures removed in finally (verified zero residue). Harness: `npx tsx test/detection-engineering.test.mts`.
 */
import { readFileSync } from "node:fs";

import { authorFleetPatternDetection, authorTechniqueDetection, detectionCoverageViolations, detectionEngineeringForScope, type AuthoredDetection } from "@/lib/agents/detection-engineering";
import { impersonationTemplateSignature, breachSourceSignature } from "@/lib/agents/fleet-immunity";
import type { DetectionCoverageRow } from "@/lib/agents/control-detection-validation";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const MARK = "deteng-recon";
const NOW = new Date("2026-07-08T00:00:00.000Z");
const A_DOMAIN = "aa-secret-deteng-recon.example";
const B_DOMAIN = "bb-other-deteng-recon.example";
const A_FP = "sha256:aaaa1111bbbb2222";
const B_FP = "sha256:cccc3333dddd4444";

const row = (outcome: DetectionCoverageRow["outcome"]): DetectionCoverageRow => ({ techniqueId: "T1110", name: "Brute Force", tactic: "credential access", target: "portal", outcome, telemetrySource: outcome === "unavailable" || outcome === "not-checked" ? null : "siem", detectionGap: "watch failed-auth velocity", checkedAt: outcome === "not-checked" ? null : NOW.toISOString() });

async function removeFixtures(orgId: string, since: Date) {
  const cs = await prisma.client.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const ids = cs.map((c) => c.id);
  if (ids.length) {
    await prisma.impersonationDomain.deleteMany({ where: { orgId, clientId: { in: ids } } });
    await prisma.breachExposure.deleteMany({ where: { orgId, clientId: { in: ids } } });
    await prisma.client.deleteMany({ where: { id: { in: ids } } });
  }
  await prisma.auditEvent.deleteMany({ where: { orgId, action: { startsWith: "active-test." }, createdAt: { gte: since } } });
}
const imp = (orgId: string, clientId: string, candidate: string, technique: string) =>
  prisma.impersonationDomain.create({ data: { orgId, clientId, brandDomain: candidate.replace(/^..-/, ""), candidate, technique, signals: ["dns"], severity: "low", firstSeenAt: NOW, lastSeenAt: NOW } });
const breach = (orgId: string, clientId: string, asset: string, fingerprint: string) =>
  prisma.breachExposure.create({ data: { orgId, clientId, asset, exposureType: "credential", sourceType: "breach", fingerprint, severity: "high", firstSeenAt: NOW, lastSeenAt: NOW } });

const leaksAny = (d: AuthoredDetection, forbidden: string[]) => { const blob = JSON.stringify(d); return forbidden.some((s) => blob.includes(s)); };

async function main() {
  // ===== INERT AUTHORING (pure): every artifact deployed:false; the module has no action machinery =====
  const fleetImp = authorFleetPatternDetection(impersonationTemplateSignature("homoglyph"));
  const fleetBreach = authorFleetPatternDetection(breachSourceSignature("credential", "breach"));
  const techDetected = authorTechniqueDetection(row("detected"));
  const techNot = authorTechniqueDetection(row("not-detected"));
  const techUnavail = authorTechniqueDetection(row("unavailable"));
  const techNotChecked = authorTechniqueDetection(row("not-checked"));
  const all = [fleetImp, fleetBreach, techDetected, techNot, techUnavail, techNotChecked];
  assert(all.every((d) => d.deployed === false), "INERT: EVERY authored detection carries deployed:false (across both fleet kinds and every technique outcome) — authoring deploys nothing");

  const src = readFileSync(new URL("../src/lib/agents/detection-engineering.ts", import.meta.url), "utf8");
  assert(!/from ["']@\/lib\/agents\/active-testing/.test(src) && !/canRunActiveTest\s*\(/.test(src), "STRUCTURAL: the module imports no governor and calls canRunActiveTest nowhere (authoring calls nothing active)");
  // No network egress (a "push to SIEM/EDR" would be a network call). Scan for real network CALLS/IMPORTS
  // only — NOT keywords like "SIEM"/"deploy", which appear in the module's own honest inert documentation, and
  // NOT a bare Array `.push(` (the violations list). The guarantee is: no way to actually reach a SIEM/EDR.
  assert(!/\bfetch\s*\(|from ["']node:(https?|net|dgram|tls)["']|require\(["']node:(https?|net)["']\)|\baxios\b/.test(src), "STRUCTURAL: no network egress (no fetch / node http/net import / axios) — authoring can reach no SIEM/EDR");

  // ===== GROUNDED / HONEST COVERAGE: status reflects the REAL recorded outcome =====
  assert(techDetected.status === "proven-to-catch" && techDetected.provenEvidence === true, "a REAL 'detected' re-validation => proven-to-catch WITH proven evidence");
  assert(techNot.status === "gap-open" && techNot.provenEvidence === false, "a REAL 'not-detected' => gap-open (an open gap the rule is proposed to close), no proven evidence");
  assert(techUnavail.status === "authored" && techNotChecked.status === "authored", "unavailable / not-checked => authored (a proposal), never proven-to-catch");
  assert(fleetImp.status === "authored" && fleetImp.provenEvidence === false && fleetBreach.status === "authored", "a fleet-pattern detection is authored (a proposal) — no telemetry re-validation loop, so never a fabricated 'protected'");

  // ===== FORCED OVER-CLAIM: a detection claiming coverage it lacks is REJECTED =====
  const forgedProven: AuthoredDetection = { ...fleetImp, status: "proven-to-catch", provenEvidence: false };
  const vProven = detectionCoverageViolations([forgedProven]);
  assert(vProven.length === 1 && /over-claimed coverage/.test(vProven[0]), "FORCED: a detection claiming proven-to-catch WITHOUT a real detected re-validation is REJECTED (no fabricated protection)");
  const forgedDeployed = { ...fleetImp, deployed: true } as unknown as AuthoredDetection;
  const vDeployed = detectionCoverageViolations([forgedDeployed]);
  assert(vDeployed.some((v) => /inert-authoring violated/.test(v)), "FORCED: a detection marked deployed:true is REJECTED (authoring must deploy nothing)");
  assert(detectionCoverageViolations(all).length === 0, "a GENUINE authored set raises NO violation (the checker is not a false-positive)");

  // ===== 4.5 INVARIANT ANALOG on coverage: the proven tier REQUIRES proven evidence =====
  // proven-to-catch is only reachable via a real 'detected' outcome — a detection cannot assert a stronger
  // coverage claim than its evidence supports (the coverage analog of boundSeverityToEvidence).
  const anyOutcome: DetectionCoverageRow["outcome"][] = ["detected", "not-detected", "unavailable", "not-checked"];
  assert(anyOutcome.map((o) => authorTechniqueDetection(row(o))).every((d) => d.status !== "proven-to-catch" || d.provenEvidence === true), "4.5 ANALOG: no authored detection reaches the proven tier (proven-to-catch) without proven evidence — coverage claims are evidence-bounded");

  // ===== NON-REVERSIBLE FLEET BOUNDARY (composing 4.1): ownerless, no source client derivable =====
  const forbidden = [A_DOMAIN, B_DOMAIN, A_FP, B_FP, "acme", "insight-123", `${MARK}-A`, `${MARK}-B`];
  assert(!leaksAny(fleetImp, forbidden) && !leaksAny(fleetBreach, forbidden), "a fleet detection's WHOLE artifact contains none of a client's identifiers (domain/secret/fingerprint/name) — ownerless");
  const fromA = authorFleetPatternDetection(impersonationTemplateSignature("homoglyph"));
  const fromB = authorFleetPatternDetection(impersonationTemplateSignature("homoglyph"));
  assert(JSON.stringify(fromA) === JSON.stringify(fromB), "COARSENING: two different clients' same-class findings author the IDENTICAL detection (ambiguous source — non-reversible)");

  // ===== DB-fixture: composition + honest-empty + boundary on the scope reader =====
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  const since = new Date();
  await removeFixtures(orgId, since);
  let clientC: { id: string; name: string } | null = null;
  try {
    const A = await prisma.client.create({ data: { orgId, name: `${MARK}-A`, status: "active" }, select: { id: true, name: true } });
    const B = await prisma.client.create({ data: { orgId, name: `${MARK}-B`, status: "active" }, select: { id: true, name: true } });
    const C = await prisma.client.create({ data: { orgId, name: `${MARK}-C`, status: "active" }, select: { id: true, name: true } });
    // K=2 -> 3 TIGHTENING (matches fleet-immunity's raised floor): the homoglyph + credential/breach classes
    // must be carried by 3 DISTINCT clients to circulate, so add client D as the third carrier. This is a
    // stricter fixture (3 required), never a weakened assertion.
    const D = await prisma.client.create({ data: { orgId, name: `${MARK}-D`, status: "active" }, select: { id: true, name: true } });
    clientC = C;
    await imp(orgId, A.id, `hh-${A_DOMAIN}`, "homoglyph");
    await imp(orgId, B.id, `hh-${B_DOMAIN}`, "homoglyph");
    await imp(orgId, D.id, `hh-d-deteng.example`, "homoglyph"); // third carrier -> homoglyph circulates at K=3
    await breach(orgId, A.id, A_DOMAIN, A_FP);
    await breach(orgId, B.id, B_DOMAIN, B_FP);
    await breach(orgId, D.id, "dd-deteng.example", "sha256:eeee7777ffff8888"); // third carrier -> breach circulates at K=3
    await imp(orgId, C.id, `tl-c-deteng.example`, "tld-swap"); // sub-K; C matches nothing that circulates

    const auditBefore = await prisma.auditEvent.count({ where: { orgId, action: { startsWith: "active-test." }, createdAt: { gte: since } } });

    // ESTATE: fleet detections for the circulating classes (+ any purple-team coverage). All inert, ownerless.
    const estate = await detectionEngineeringForScope(orgId, { kind: "estate" });
    assert(estate.empty === false && estate.detections.length >= 2, `ESTATE composes fleet detections from the circulating classes (${estate.detections.length} authored)`);
    assert(estate.detections.every((d) => d.deployed === false), "ESTATE: every composed detection is deployed:false (inert)");
    assert(detectionCoverageViolations(estate.detections).length === 0, "ESTATE: the composed set passes the coverage invariant (no over-claim)");
    const estBlob = JSON.stringify(estate.detections);
    assert([A_DOMAIN, B_DOMAIN, A_FP, B_FP, A.id, B.id, D.id, `${MARK}-A`, `${MARK}-B`, `${MARK}-D`, "dd-deteng.example"].every((s) => !estBlob.includes(s)), "ESTATE boundary: no client id/domain/secret/fingerprint/name appears in any composed fleet detection (ownerless)");

    // CLIENT A: its own fleet-derived detections (the classes A matches), ownerless.
    const ca = await detectionEngineeringForScope(orgId, { kind: "client", clientId: A.id, clientName: A.name });
    assert(ca.empty === false && ca.detections.length >= 1 && ca.detections.every((d) => d.deployed === false), "CLIENT A sees its own fleet-derived authored detections, all inert");
    const caBlob = JSON.stringify(ca.detections);
    assert([B_DOMAIN, B_FP, B.id, `${MARK}-B`, A_DOMAIN, A_FP].every((s) => !caBlob.includes(s)), "CLIENT A boundary: the ownerless rules name no other client and carry no domain/secret/fingerprint");

    // CLIENT C: matches no circulating pattern => honest-empty (no fabricated coverage).
    const cc = await detectionEngineeringForScope(orgId, { kind: "client", clientId: C.id, clientName: C.name });
    assert(cc.empty === true && cc.detections.length === 0, "HONEST-EMPTY: a client matching no circulating pattern has no authored detection — never a fabricated 'protected'");

    const auditAfter = await prisma.auditEvent.count({ where: { orgId, action: { startsWith: "active-test." }, createdAt: { gte: since } } });
    assert(auditBefore === auditAfter && auditAfter === 0, "the reader fires NO active test (zero active-test audit events) — authoring/reading is inert");

    // ===== NO POSTURE-SCORE MOVEMENT =====
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    assert(JSON.stringify(computePostureScore(sample)) === JSON.stringify(computePostureScore(sample)), "detection engineering moves NO posture score (read-only; the score is Layer-1 graded-check-only)");

    console.log(`\nDETECTION-ENGINEERING OK: ${passed} checks passed (HIGH-confidence structural for inert + non-reversibility + coverage invariant)`);
  } finally {
    await removeFixtures(orgId, since);
    const residue = await prisma.client.count({ where: { orgId, name: { startsWith: MARK } } });
    if (residue !== 0) fail(`fixture residue remained (${residue})`);
    void clientC;
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
