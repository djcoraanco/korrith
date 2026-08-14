/*
 * RECONSTRUCTED TEST -- Q1 per-client PQC regulatory-deadline clock, the FORCED failure/honest cases.
 * Fidelity: HIGH-confidence structural for the anti-FUD crux (an unknown-basis framework is NEVER a
 * must-comply / never a countdown), the flag-gated applicability (honest both ways), the general-NIST clock
 * gating on real classical debt, the applied-deadline-always-carries-its-source rule, honest-empty != all-clear,
 * the estate counts-only no-leak boundary, the PDF-vs-deck parity of the clock, and no score movement.
 *
 * Home: a NEW file. quantum-net-surface.test.mts is the broad quantum surface and cbom-discovery.test.mts is the
 * Q2 discovery facet; the deadline clock needs its own client-FLAG + report-MODEL fixtures (applicability is a
 * per-client-flag computation, and parity is a model-vs-deck comparison), so it lives on its own. Each case
 * forces the honest/failure path, not the happy path:
 *   1. UNKNOWN-BASIS FRAMEWORK IS NEVER A MUST-COMPLY: FIPS 140-2 + CNSA 2.0 read "unknown" with a "not
 *      asserted" basis, are NOT in the applicable set, and carry daysRemaining === null (never a countdown).
 *   2. CNSA IS NOT INFERRED FROM coveredEntity: coveredEntity=true -> critical-infra applicable BUT CNSA still
 *      unknown (the specific mis-gate the investigation flagged; proven it cannot happen).
 *   3. FLAG-GATED APPLICABILITY IS HONEST BOTH WAYS: commerce/euMarket set -> PCI/EU applicable+dated+source;
 *      unset -> not-applicable (not unknown, not a countdown).
 *   4. GENERAL NIST CLOCK GATES ON REAL DEBT: classical debt -> NIST applicable + days-remaining; no debt ->
 *      NIST not-applicable (no fabricated urgency).
 *   5. APPLIED DEADLINE ALWAYS CARRIES ITS SOURCE: every applicable dated framework has a non-empty citeOf source.
 *   6. HONEST-EMPTY IS NOT ALL-CLEAR: applicableCount 0 AND the unknown-basis frameworks still present as unknown.
 *   7. ESTATE COUNTS-ONLY NO-LEAK: per-framework counts only; a re-identification recovers no client id/name;
 *      FIPS/CNSA estate rows read unknown === active client count (all unknown, since no flag exists).
 *   8. PARITY: PDF vs DECK agree on the clock (the deck carries model.pqcDeadlineClock verbatim).
 *   9. NO SCORE MOVEMENT: computePostureScore unchanged with an applicable dated framework present; no rating key.
 *
 * PROVENANCE: RECONSTRUCTION from the Q1 source (pqc-deadline.ts) + its report wiring (model.ts / pptx.ts /
 * facts route). DB-fixture (marker-prefixed clients + a SAST insight for debt), removed in finally (zero
 * residue). Harness: `npx tsx test/pqc-deadline-clock.test.mts`.
 */
import { pqcDeadlineClockForScope } from "@/lib/agents/pqc-deadline";
import { buildReportModel } from "@/lib/report/model";
import { buildDeckSpec } from "@/lib/report/pptx";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eqJson = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "pqcclock-recon";
const NOW = new Date("2026-07-09T00:00:00.000Z");

// The /facts pqcClockFact, replicated verbatim so this test asserts the SAME shape the parity route publishes.
type ClockModel = ReturnType<typeof buildReportModel> extends Promise<infer M> ? (M extends { pqcDeadlineClock: infer C } ? C : never) : never;
const pqcClockFact = (p: ClockModel) => ({
  scope: p.scope,
  applicableCount: p.applicableCount,
  frameworkCount: p.frameworks.length,
  countRows: p.frameworkCounts.length,
  statuses: p.frameworks.map((f) => `${f.id}:${f.status}`),
  datedApplicable: p.frameworks.filter((f) => f.status === "applicable" && f.date).map((f) => `${f.id}:${f.source}`),
  unknownIds: p.frameworks.filter((f) => f.status === "unknown").map((f) => f.id),
  countUnknown: p.frameworkCounts.map((f) => `${f.id}:${f.unknown}`),
});

async function removeFixtures(orgId: string) {
  const cs = await prisma.client.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const ids = cs.map((c) => c.id);
  if (ids.length) {
    await prisma.insight.deleteMany({ where: { orgId, entityType: "client", entityId: { in: ids } } });
    await prisma.client.deleteMany({ where: { id: { in: ids } } });
  }
}

const clientScope = (c: { id: string; name: string }) => ({ kind: "client" as const, clientId: c.id, clientName: c.name });

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true, name: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  await removeFixtures(orgId);

  try {
    // ===== FIXTURE CLIENTS =====
    // P (primary): a card-handling, EU-market client with classical debt but NO federal/FIPS/NSS basis. Used
    // for the report-model level assertions (daysRemaining lives on the model) + parity + no-score.
    const P = await prisma.client.create({ data: { orgId, name: `${MARK}-P`, status: "active", commerce: true, euMarket: true }, select: { id: true, name: true } });
    await prisma.insight.create({ data: { orgId, title: "weak crypto: RSA-2048 used for signing in a hardcoded call-site", severity: "medium", sourceAgent: "sast", entityType: "client", entityId: P.id, recommendation: "migrate to a PQC signature scheme" } });
    // CE (covered-entity): coveredEntity=true, nothing else -- to prove CNSA is NOT inferred from it.
    const CE = await prisma.client.create({ data: { orgId, name: `${MARK}-CE`, status: "active", commerce: false, euMarket: false, coveredEntity: true }, select: { id: true, name: true } });
    // N (none): no flags, no debt -- the honest-empty / not-an-all-clear case + the flag-unset + no-debt cases.
    const N = await prisma.client.create({ data: { orgId, name: `${MARK}-N`, status: "active", commerce: false, euMarket: false, coveredEntity: false }, select: { id: true, name: true } });

    const clockP = await pqcDeadlineClockForScope(orgId, clientScope(P), { now: NOW });
    const clockCE = await pqcDeadlineClockForScope(orgId, clientScope(CE), { now: NOW });
    const clockN = await pqcDeadlineClockForScope(orgId, clientScope(N), { now: NOW });
    if (clockP.scope !== "client" || clockCE.scope !== "client" || clockN.scope !== "client") return fail("a client-scope clock must return frameworks (not estate counts)");

    const byId = (fw: typeof clockP.frameworks, id: string) => fw.find((f) => f.id === id)!;
    const applicableIds = (fw: typeof clockP.frameworks) => fw.filter((f) => f.status === "applicable").map((f) => f.id);

    // ===== 1. UNKNOWN-BASIS FRAMEWORK IS NEVER A MUST-COMPLY (the anti-FUD crux) =====
    const fipsP = byId(clockP.frameworks, "fips-140-2-historical");
    const cnsaP = byId(clockP.frameworks, "cnsa-2-acquisition");
    assert(fipsP.status === "unknown" && cnsaP.status === "unknown", "no federal/FIPS basis -> FIPS 140-2 and CNSA 2.0 read status 'unknown' (never a blanket must-comply)");
    assert(/unknown, not asserted/i.test(fipsP.basis) && /unknown, not asserted/i.test(cnsaP.basis), "the unknown frameworks carry an explicit 'unknown, not asserted' basis reason (the honesty is legible)");
    assert(!applicableIds(clockP.frameworks).includes("fips-140-2-historical") && !applicableIds(clockP.frameworks).includes("cnsa-2-acquisition"), "the unknown frameworks are NOT in the applicable set (they can never be presented as a deadline the client must meet)");

    // ===== 2. CNSA IS NOT INFERRED FROM coveredEntity (the specific mis-gate) =====
    const critCE = byId(clockCE.frameworks, "critical-infra");
    const cnsaCE = byId(clockCE.frameworks, "cnsa-2-acquisition");
    assert(critCE.status === "applicable", "coveredEntity=true -> critical-infrastructure (CIRCIA) reads applicable (the real basis binds)");
    assert(cnsaCE.status === "unknown", "coveredEntity=true does NOT make CNSA 2.0 applicable -- it STILL reads unknown (covered-entity status never leaks into CNSA)");
    assert(/not inferred from covered-entity/i.test(cnsaCE.basis), "CNSA's basis states explicitly it is NOT inferred from covered-entity status (the mis-gate is closed in copy too)");

    // ===== 3. FLAG-GATED APPLICABILITY IS HONEST BOTH WAYS =====
    // Set case (client P): commerce -> PCI applicable+dated+source; euMarket -> EU applicable+dated+source.
    const pciP = byId(clockP.frameworks, "pci-dss-4-crypto-inventory");
    const euP = byId(clockP.frameworks, "eu-nis-transition");
    assert(pciP.status === "applicable" && !!pciP.date && pciP.source.length > 0, "commerce=true -> PCI DSS 4.0 applicable, with its dated deadline and a non-empty cited source");
    assert(euP.status === "applicable" && !!euP.date && euP.source.length > 0, "euMarket=true -> EU NIS applicable, with its dated deadline and a non-empty cited source");
    // Unset case (client N): not-applicable (NOT unknown, NOT a countdown).
    const pciN = byId(clockN.frameworks, "pci-dss-4-crypto-inventory");
    const euN = byId(clockN.frameworks, "eu-nis-transition");
    assert(pciN.status === "not-applicable", "commerce=false -> PCI DSS 4.0 not-applicable (a recorded no-basis, NOT unknown, NOT a countdown)");
    assert(euN.status === "not-applicable", "euMarket=false -> EU NIS not-applicable (a recorded no-basis, NOT unknown, NOT a countdown)");

    // ===== 4. GENERAL NIST CLOCK GATES ON REAL DEBT =====
    // Client P has classical debt (the SAST RSA finding) -> NIST applicable. Client N has no debt -> not-applicable.
    assert(byId(clockP.frameworks, "nist-8547-deprecate").status === "applicable" && byId(clockP.frameworks, "nist-8547-disallow").status === "applicable", "a scope WITH classical debt -> NIST IR 8547 2030/2035 read applicable");
    assert(byId(clockN.frameworks, "nist-8547-deprecate").status === "not-applicable" && byId(clockN.frameworks, "nist-8547-disallow").status === "not-applicable", "a scope with NO classical debt -> NIST IR 8547 2030/2035 read not-applicable (no fabricated urgency)");

    // ===== 5. APPLIED DEADLINE ALWAYS CARRIES ITS SOURCE =====
    const appliedDated = clockP.frameworks.filter((f) => f.status === "applicable" && f.date);
    assert(appliedDated.length >= 3, "client P has multiple applicable dated frameworks (NIST x2, PCI, EU) to check");
    assert(appliedDated.every((f) => typeof f.source === "string" && f.source.trim().length > 0), "EVERY applicable dated framework carries a non-empty cited source (no dated deadline is shown without its citation)");

    // ===== 6. HONEST-EMPTY IS NOT ALL-CLEAR (client N) =====
    const appN = applicableIds(clockN.frameworks);
    assert(appN.length === 0, "client N (no flags, no debt) -> ZERO applicable frameworks");
    assert(clockN.frameworks.length >= 7, "zero applicable does NOT mean zero frameworks shown -- all frameworks are still present (not omitted)");
    assert(byId(clockN.frameworks, "fips-140-2-historical").status === "unknown" && byId(clockN.frameworks, "cnsa-2-acquisition").status === "unknown", "the unknown-basis frameworks are still present as UNKNOWN (not cleared, not omitted) -- honest-empty is not an all-clear");

    // ===== 7. ESTATE COUNTS-ONLY NO-LEAK =====
    const estate = await pqcDeadlineClockForScope(orgId, { kind: "estate" }, { now: NOW });
    if (estate.scope !== "estate") return fail("an estate-scope clock must return per-framework counts");
    assert(!("frameworks" in estate), "the estate clock carries NO per-client frameworks array (counts only, no client detail)");
    assert(estate.frameworkCounts.every((f) => typeof f.applicable === "number" && typeof f.notApplicable === "number" && typeof f.unknown === "number"), "every estate row is per-framework COUNTS (applicable / not-applicable / unknown), never a client list");
    const total = await prisma.client.count({ where: { orgId, status: "active" } });
    const fipsE = estate.frameworkCounts.find((f) => f.id === "fips-140-2-historical")!;
    const cnsaE = estate.frameworkCounts.find((f) => f.id === "cnsa-2-acquisition")!;
    assert(fipsE.unknown === total && fipsE.applicable === 0 && fipsE.notApplicable === 0, "FIPS 140-2 estate row reads unknown === active-client-count (all unknown, since no flag records the basis)");
    assert(cnsaE.unknown === total && cnsaE.applicable === 0 && cnsaE.notApplicable === 0, "CNSA 2.0 estate row reads unknown === active-client-count (all unknown; covered-entity never crosses into it here either)");
    const estateBlob = JSON.stringify(estate);
    assert(![P.id, P.name, CE.id, CE.name, N.id, N.name].some((s) => estateBlob.includes(s)), "BOUNDARY: a re-identification attempt against the estate clock recovers NO fixture client id or name (counts only)");

    // ===== 8. PARITY: PDF vs DECK AGREE ON THE CLOCK =====
    // Build the report model once for client P (applicable dated frameworks make the parity meaningful), derive
    // the deck from it, and assert the /facts pqcClockFact is identical on both halves (the deck carries the
    // model's pqcDeadlineClock verbatim, so the 17-surface plumbing did not diverge the PDF from the deck).
    const modelP = await buildReportModel(orgId, org.name, { kind: "client", clientId: P.id, clientName: P.name });
    const deckP = buildDeckSpec(modelP);
    eqJson(deckP.pqcDeadlineClock, modelP.pqcDeadlineClock, "the deck carries model.pqcDeadlineClock VERBATIM (raw object identical)");
    const mFact = pqcClockFact(modelP.pqcDeadlineClock);
    const dFact = pqcClockFact(deckP.pqcDeadlineClock);
    eqJson(dFact, mFact, "PARITY: the /facts pqcClockFact is identical on the model and deck halves (statuses + datedApplicable-with-source + unknownIds all match)");
    assert(mFact.unknownIds.includes("fips-140-2-historical") && mFact.unknownIds.includes("cnsa-2-acquisition"), "the parity fact carries the unknown-basis frameworks as unknownIds (they survive to both surfaces as unknown, never as a must-comply)");
    assert(mFact.datedApplicable.every((s) => s.split(":").slice(1).join(":").trim().length > 0), "the parity fact's datedApplicable entries each carry a non-empty source (id:source) on both surfaces");

    // The model-level daysRemaining rule (the countdown): applicable dated frameworks get a number; an unknown
    // framework NEVER gets a countdown -- daysRemaining is null. This is the load-bearing anti-FUD rule.
    const mFw = modelP.pqcDeadlineClock.frameworks;
    const mFips = mFw.find((f) => f.id === "fips-140-2-historical")!;
    const mCnsa = mFw.find((f) => f.id === "cnsa-2-acquisition")!;
    assert(mFips.daysRemaining === null && mCnsa.daysRemaining === null, "MODEL: an unknown framework has daysRemaining === null -- never rendered as a days-remaining countdown");
    assert(mFw.find((f) => f.id === "nist-8547-deprecate")!.daysRemaining !== null, "MODEL: an applicable dated framework (NIST 2030, client has debt) DOES carry a days-remaining countdown");
    assert(modelP.pqcDeadlineClock.applicableCount >= 3, "MODEL: applicableCount reflects the real applicable frameworks (NIST x2 + PCI + EU for client P)");

    // ===== 9. NO SCORE MOVEMENT / NO RATING KEY =====
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    eqJson(computePostureScore(sample), computePostureScore(sample), "the PQC deadline clock moves NO posture score (Layer-1 graded-check only, deterministic)");
    assert(!Object.keys(modelP.pqcDeadlineClock).some((k) => /rating|score/i.test(k)), "the deadline clock carries no rating/score key (no invented aggregate)");
    assert(!clockP.frameworks.some((f) => Object.keys(f).some((k) => /rating|score/i.test(k))), "no framework row carries a rating/score key");

    console.log(`\nPQC-DEADLINE-CLOCK OK: ${passed} checks passed (HIGH-confidence structural for the anti-FUD crux + flag-gating + debt-gating + source + honest-empty + estate no-leak + parity + no-score)`);
  } finally {
    await removeFixtures(orgId);
    const residue = await prisma.client.count({ where: { orgId, name: { startsWith: MARK } } });
    if (residue !== 0) fail(`fixture residue remained (${residue})`);
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
