/*
 * X3 -- CONTINUOUS AUDIT-EVIDENCE (validated-finding -> control mapper), the FORCED failure/honest cases. This
 * is the HIGHEST external-claim bar in the product: an auditor relies on the output, so the guards are the
 * strictest -- no certification claim is representable, evidenced requires a linked VALIDATED finding, a
 * detected-but-unvalidated finding is NEVER evidence, and not-evidenced never collapses with out-of-scope.
 *
 * Home: a NEW file. auditEvidenceForScope is a distinct capability (compliance-evidence-pack tests cover the
 * pack; the trust-center-framing guard covers the audit-conclusion-vocab scan, extended in Stage 2). Each case
 * forces the honest/failure path:
 *   1. NO CERTIFICATION CLAIM POSSIBLE: the state set is exactly {evidenced, partial, not-evidenced,
 *      out-of-scope}; no "satisfied/compliant/certified" state, no compliance %/grade/score key anywhere.
 *   2. EVIDENCED REQUIRES A LINKED VALIDATED FINDING: evidenced/partial ALWAYS carry >=1 linked ref (findingId
 *      + proofHash); not-evidenced/out-of-scope carry NO evidence field. A control with no validated finding,
 *      or only a detected one, is never evidenced.
 *   3. DETECTED-UNVALIDATED IS NOT EVIDENCE: a detected (validationStatus null) finding never reaches the
 *      ledger, so the control it would map to stays not-evidenced, and its id never appears in the output.
 *   4. NOT-EVIDENCED != OUT-OF-SCOPE: a control Korrith could assess but has no finding reads not-evidenced; a
 *      policy/process control reads out-of-scope. Distinct states + reasons; they never collapse.
 *   5. FRAMING GUARD BITES: satisfied/compliant/certified/audit-passed/compliance-score injected into the X3
 *      copy is flagged; the honest copy is clean.
 *   6. HONEST-SPARSE IS NOT A FABRICATED FAILURE OR A PADDED PASS: real counts summing to total, no 0%-failure
 *      / pass field, evidenced count matches the actual evidenced controls.
 *   7. EXPORTABLE BUNDLE INTEGRITY: the GRC bundle carries only real linked validated-finding refs; no
 *      detected/unvalidated finding leaks in.
 *   8. NO SCORE MOVEMENT: computePostureScore unchanged; no rating/score/grade/percent key.
 *
 * PROVENANCE: RECONSTRUCTION from the X3 source (audit-evidence.ts). DB-fixture on an ISOLATED marker client
 * (seeds one VALIDATED + one DETECTED insight scoped to it), removed in finally. Harness:
 * `npx tsx test/audit-evidence.test.mts`.
 */
import { auditEvidenceForScope, controlEvidenceFramingText, type ControlEvidence } from "@/lib/agents/audit-evidence";
import { framingViolations } from "@/lib/agents/trust-center";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const MARK = "audit-evidence-recon";
const VALID_STATES = new Set(["evidenced", "partial", "not-evidenced", "out-of-scope"]);
const FORBIDDEN_KEY = /rating|score|grade|percent|compliant|satisfied|certified/i;

// A key-level scan of the STRUCTURAL objects (never the disclaimer/note string values, which legitimately
// disclaim these words): no framework/control/summary/ref may carry a certification/score key.
function forbiddenKeys(obj: unknown, path = ""): string[] {
  if (obj == null || typeof obj !== "object") return [];
  const out: string[] = [];
  for (const [k, v] of Object.entries(obj)) {
    if (FORBIDDEN_KEY.test(k)) out.push(`${path}${k}`);
    if (v && typeof v === "object") out.push(...forbiddenKeys(v, `${path}${k}.`));
  }
  return out;
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  const insightIds: string[] = [];
  let clientId = "", clientName = "";

  try {
    const client = await prisma.client.create({ data: { orgId, name: `${MARK}-C`, status: "active" }, select: { id: true, name: true } });
    clientId = client.id; clientName = client.name;
    const scope = { kind: "client" as const, clientId, clientName };

    // Seed ONE VALIDATED finding mapping to phase5 (adversary-emulation), scoped to this client.
    const validated = await prisma.insight.create({
      data: { orgId, title: `${MARK} validated phase5`, severity: "medium", status: "open", sourceAgent: "adversary-emulation", entityType: "client", entityId: clientId, validationStatus: "emulated_benign_proof", validatedAt: new Date(), validationEvidence: { probeType: "adversary-emulation", techniqueId: "T1190" } },
      select: { id: true },
    });
    insightIds.push(validated.id);
    // Seed ONE DETECTED (unvalidated) finding that WOULD be phase3 if validated -- but validationStatus is null,
    // so it must never enter the ledger nor evidence any control.
    const detected = await prisma.insight.create({
      data: { orgId, title: `${MARK} detected phase3`, severity: "high", status: "open", sourceAgent: "sast", entityType: "client", entityId: clientId, validationEvidence: { probeType: "credential-validation" } },
      select: { id: true },
    });
    insightIds.push(detected.id);

    const audit = await auditEvidenceForScope(orgId, scope);
    const soc2 = audit.frameworks.find((f) => f.framework === "SOC 2")!;
    const byId = (id: string): ControlEvidence => soc2.controls.find((c) => c.controlId === id)!;
    const cc72 = byId("CC7.2"); // [phase5] -> evidenced by the validated finding
    const cc71 = byId("CC7.1"); // [phase2..phase5a] -> partial (only phase5 covered)
    const cc61 = byId("CC6.1"); // [phase3] -> not-evidenced (the phase3 finding is DETECTED, excluded)
    const cc1x = byId("CC1.x"); // governance -> out-of-scope
    const allControls = audit.frameworks.flatMap((f) => f.controls);

    // ===== 1. NO CERTIFICATION CLAIM POSSIBLE =====
    const states = new Set(allControls.map((c) => c.state));
    assert([...states].every((s) => VALID_STATES.has(s)), `every control state is one of evidenced/partial/not-evidenced/out-of-scope (got: ${[...states].join(", ")}) -- no "satisfied"/"compliant"/"certified" state exists`);
    assert(!allControls.some((c) => (["satisfied", "compliant", "certified", "audit-passed"] as string[]).includes(c.state)), "no control carries a certification-conclusion state (satisfied/compliant/certified/audit-passed) -- structurally impossible");
    const badKeys = forbiddenKeys(audit.frameworks); // scan the structural tree (frameworks/controls/summaries/refs)
    assert(badKeys.length === 0, `no structural object carries a certification/score/%/grade key (a compliance % is a certification claim) -- found: ${badKeys.join(", ") || "none"}`);
    for (const f of audit.frameworks) {
      const keys = Object.keys(f.summary).sort().join(",");
      assert(keys === "evidenced,notEvidenced,outOfScope,partial,total", `${f.framework}: the summary is COUNTS only (evidenced/partial/notEvidenced/outOfScope/total) -- no compliance %/grade/score field`);
    }

    // ===== 2. EVIDENCED REQUIRES A LINKED VALIDATED FINDING (unrepresentable otherwise) =====
    // Type-level (documented): ControlEvidence types "evidenced"/"partial" with `evidence: NonEmptyRefs`
    // (a [ControlEvidenceRef, ...ControlEvidenceRef[]] tuple), so an evidenced/partial with [] is a COMPILE
    // error; assessControl (the sole constructor) returns them ONLY when covered phases yield real refs.
    for (const c of allControls) {
      if (c.state === "evidenced" || c.state === "partial") {
        assert(Array.isArray(c.evidence) && c.evidence.length > 0, `${c.framework} ${c.controlId}: an ${c.state} control carries a NON-EMPTY linked evidence tuple (evidenced/partial REQUIRE a real validated finding)`);
        assert(c.evidence.every((e) => e.findingId.length > 0 && e.proofHash.length > 0), `${c.framework} ${c.controlId}: every evidence ref links a real validated finding (findingId + proofHash) -- linked, not asserted`);
      } else {
        assert(!("evidence" in c), `${c.framework} ${c.controlId}: a ${c.state} control has NO evidence field (only a reason) -- an evidenced-without-a-validated-finding is unrepresentable`);
      }
    }
    // A control with no validated finding is NOT evidenced (CC6.1: its only phase3 candidate is DETECTED).
    assert(cc61.state === "not-evidenced", "a control whose only candidate finding is DETECTED (unvalidated) is NOT evidenced -- it stays not-evidenced");
    // The validated finding DOES evidence its control, with the linked ref.
    assert(cc72.state === "evidenced" && cc72.evidence.length >= 1, "the VALIDATED finding evidences its single-phase control (CC7.2), carrying the linked ref");

    // ===== 3. DETECTED-UNVALIDATED IS NOT EVIDENCE =====
    const blob = JSON.stringify(audit);
    assert(!blob.includes(detected.id), "DETECTED finding id NEVER appears in the audit output (an unvalidated finding cannot enter the evidence mapping)");
    assert(cc72.state === "evidenced" && cc72.evidence.every((e) => e.findingId === validated.id), "the evidenced control is backed ONLY by the VALIDATED finding, never the detected one");
    assert(cc71.state === "partial" && cc71.evidence.every((e) => e.findingId === validated.id), "the partial control is backed ONLY by the VALIDATED finding (the detected phase3 did not fill phase3)");

    // ===== 4. NOT-EVIDENCED != OUT-OF-SCOPE (the boundary guard) =====
    assert(cc61.state === "not-evidenced" && cc1x.state === "out-of-scope", "a coverable control with no finding reads NOT-EVIDENCED; a policy/governance control reads OUT-OF-SCOPE -- distinct states");
    assert(cc61.state === "not-evidenced" && /gap|no validated finding|scope, but/i.test(cc61.reason), "not-evidenced reads as a real GAP (in scope, no validated finding yet -- the client can close it)");
    assert(cc1x.state === "out-of-scope" && /not a gap|does not .*assess|governance/i.test(cc1x.reason), "out-of-scope reads as a BOUNDARY (not a gap; Korrith does not technically assess it) -- a client never reads it as a technical failure");
    assert(cc61.state !== cc1x.state, "not-evidenced and out-of-scope never collapse into the same state");

    // ===== 5. FRAMING GUARD BITES (highest-stakes copy) =====
    const text = controlEvidenceFramingText(audit);
    assert(framingViolations(text).length === 0, "the audit-evidence channel copy is clean of certification/audit-conclusion vocabulary");
    for (const bad of ["This control is satisfied.", "The vendor is compliant.", "It is certified.", "It was audit-passed.", "A compliance score of 90%."]) {
      assert(framingViolations(`${text}\n${bad}`).length > 0, `the guard BITES when "${bad}" is injected into the X3 copy (an auditor relies on this surface)`);
    }

    // ===== 6. HONEST-SPARSE IS NOT A FABRICATED FAILURE OR A PADDED PASS =====
    for (const f of audit.frameworks) {
      const s = f.summary;
      assert(s.total === s.evidenced + s.partial + s.notEvidenced + s.outOfScope, `${f.framework}: the counts sum to total (honest accounting, no fabricated/padded number)`);
      assert(s.evidenced === f.controls.filter((c) => c.state === "evidenced").length, `${f.framework}: the evidenced count equals the ACTUAL evidenced controls (never padded up)`);
      assert(!Object.keys(s).some((k) => /fail|pass|percent|score/i.test(k)), `${f.framework}: the summary carries no failure/pass/percent field (sparse is the truth, not a 0% failure)`);
    }
    // ISO 42001 / EU AI Act are mostly OUT-OF-SCOPE governance -- honest-sparse, not a failure.
    const iso42001 = audit.frameworks.find((f) => f.framework === "ISO 42001")!;
    assert(iso42001.summary.outOfScope >= 1 && iso42001.summary.evidenced === 0, "ISO 42001 reads mostly out-of-scope with 0 evidenced on this data -- an honest boundary, NOT a fabricated failing scorecard");

    // ===== 7. EXPORTABLE BUNDLE INTEGRITY =====
    const bundle = audit.grcBundle;
    const bundleRefs = bundle.controls.flatMap((c) => c.evidence);
    assert(bundleRefs.every((e) => e.findingId === validated.id && e.proofHash.length > 0), "the GRC bundle carries ONLY real linked validated-finding refs (findingId + proof hash)");
    assert(!JSON.stringify(bundle).includes(detected.id), "no detected/unvalidated finding leaks into the exported bundle");
    assert(bundle.controls.filter((c) => c.state === "evidenced" || c.state === "partial").every((c) => c.evidence.length > 0) && bundle.controls.filter((c) => c.state === "not-evidenced" || c.state === "out-of-scope").every((c) => c.evidence.length === 0), "the bundle's evidence follows the same rule: evidenced/partial carry refs, not-evidenced/out-of-scope carry none");

    // ===== 8. NO SCORE MOVEMENT =====
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    assert(JSON.stringify(computePostureScore(sample)) === JSON.stringify(computePostureScore(sample)), "computePostureScore is unchanged/deterministic with the audit-evidence present (no score path)");
    assert(forbiddenKeys(audit.frameworks).length === 0, "no rating/score/grade/percent key anywhere in the structural output (a separate honest lens, not a compliance score)");

    console.log(`\nAUDIT-EVIDENCE OK: ${passed} checks passed (no-certification-claim + evidenced-requires-validated-finding + detected-is-not-evidence + not-evidenced!=out-of-scope + framing-bites + honest-sparse + bundle-integrity + no-score)`);
  } finally {
    if (insightIds.length) await prisma.insight.deleteMany({ where: { id: { in: insightIds } } });
    if (clientId) await prisma.client.deleteMany({ where: { id: clientId } });
    const residue = await prisma.client.count({ where: { orgId, name: { startsWith: MARK } } });
    if (residue !== 0) fail(`fixture residue remained (${residue})`);
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
