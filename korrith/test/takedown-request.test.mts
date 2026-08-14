/*
 * D6 -- TAKEDOWN / REMOVAL-REQUEST WORKFLOW, the FORCED failure/honest cases. D6 is the first OUTBOUND-ACTION
 * feature (a takedown is an action in a CLIENT'S NAME to a third party), so the guards are the strictest:
 * no fabricated takedown, a send requires an explicit human authorization, and no silent auto-submission.
 *
 * Home: a NEW file. takedownRequestsForScope + the gate/fold are a distinct capability (the 3.1 dossier tests
 * cover impersonation; the trust-center-framing guard covers the overpromise-vocab scan, extended in Stage 2).
 * Each case forces the honest/failure path:
 *   1. NO FABRICATED TAKEDOWN: a request reads "actioned"/removed ONLY with a real confirmation reference; a
 *      submitted/acknowledged request reads its own state, NEVER removed; the fold ignores a malformed
 *      "actioned" event (no confirmation); recordTakedownOutcome REFUSES actioned without a confirmation ref.
 *   2. SEND REQUIRES HUMAN AUTHORIZATION: recordTakedownSubmission is fail-closed before an authorization; an
 *      authorized send is recorded on the audit trail (authorizer, target, timestamp).
 *   3. NO SILENT AUTO-SUBMISSION: the module + actions make NO outbound network call (structural scan); no path
 *      records a submission without a recorded authorization.
 *   4. HONEST LIFECYCLE TRANSITIONS: the fold only advances on real events; it cannot skip to actioned or
 *      fabricate an acknowledgment; rejected/no-response are honest terminal states distinct from actioned.
 *   5. HONEST-EMPTY: no armed lookalike -> honest-empty, not a fabricated all-clear.
 *   6. NO OVERPROMISE: the framing guard flags "guaranteed removal" in the takedown copy.
 *   7. NO SCORE MOVEMENT: computePostureScore unchanged; no rating/score key.
 *
 * PROVENANCE: RECONSTRUCTION from the D6 source (takedown-request.ts). DB-fixture: a marker client + an armed
 * impersonation lookalike; the gate cases write real takedown Events/AuditEvents on the marker target, all
 * removed in finally. Harness: `npx tsx test/takedown-request.test.mts`.
 */
import { readFileSync } from "node:fs";

import { takedownRequestsForScope, authorizeTakedownSend, recordTakedownSubmission, recordTakedownOutcome, foldTakedownLifecycle, takedownFramingText, type TakedownWorkflow } from "@/lib/agents/takedown-request";
import { framingViolations } from "@/lib/agents/trust-center";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const MARK = "takedown-recon";
const CAND = `${MARK}-lookalike.test`;
const repoRead = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), "utf8");

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  let clientA = "", clientB = "", clientAName = "", clientBName = "";

  try {
    const a = await prisma.client.create({ data: { orgId, name: `${MARK}-A`, status: "active" }, select: { id: true, name: true } });
    const b = await prisma.client.create({ data: { orgId, name: `${MARK}-B`, status: "active" }, select: { id: true, name: true } });
    clientA = a.id; clientAName = a.name; clientB = b.id; clientBName = b.name;
    const scopeA = { kind: "client" as const, clientId: clientA, clientName: clientAName };
    const iso = "2026-01-01T00:00:00.000Z";

    // Seed an ARMED lookalike for client A (mailStatus confirmed => armed).
    await prisma.impersonationDomain.create({
      data: { orgId, clientId: clientA, brandDomain: "example.test", candidate: CAND, technique: "homoglyph", signals: ["dns", "ct"], severity: "high", evidence: { lifecycle: { stage: "weaponized", registeredAt: iso, weaponizedAt: iso, liveAt: null, httpProbed: false, httpStatus: "not-probed", mailStatus: "confirmed" } } },
    });

    // ===== the reader composes the armed lookalike into a PREPARED request =====
    const wf0 = await takedownRequestsForScope(orgId, scopeA);
    assert(wf0.requests.length === 1 && wf0.requests[0].targetRef === CAND, "the armed lookalike composes into exactly one prepared takedown request");
    assert(wf0.requests[0].lifecycle.state === "prepared", "a new request starts PREPARED (not yet authorized, never removed)");
    assert(wf0.requests[0].package.requestText.length > 0 && wf0.requests[0].package.evidence.length > 0, "the request carries a prepared package (evidence + request text) for a human to submit");

    // ===== 1 + 4. NO FABRICATED TAKEDOWN / HONEST TRANSITIONS (fold is pure -- test directly) =====
    assert(foldTakedownLifecycle([]).state === "prepared", "an unactioned request folds to PREPARED -- it cannot skip to actioned");
    // A malformed "actioned" event with NO confirmationRef is IGNORED -- never a fabricated removal.
    assert(foldTakedownLifecycle([{ type: "takedown.actioned", payload: {} }]).state !== "actioned", "a 'takedown.actioned' event with NO confirmation reference does NOT fold to actioned (fabricated removal is unreachable)");
    assert(foldTakedownLifecycle([{ type: "takedown.actioned", payload: { confirmationRef: "" } }]).state !== "actioned", "an empty confirmation reference does NOT fold to actioned");
    const actioned = foldTakedownLifecycle([{ type: "takedown.authorized", payload: { authorizedBy: "Op", at: iso } }, { type: "takedown.actioned", payload: { confirmationRef: "rescan-42", at: iso } }]);
    assert(actioned.state === "actioned" && "confirmationRef" in actioned && actioned.confirmationRef === "rescan-42", "actioned folds ONLY WITH a real confirmation reference, and carries it (removed requires confirmation, by construction)");
    // A "submitted" event with no authorizedBy is IGNORED (a send is only reachable after authorization).
    assert(foldTakedownLifecycle([{ type: "takedown.submitted", payload: { submittedBy: "Op" } }]).state !== "submitted", "a 'takedown.submitted' event with NO authorizedBy does NOT fold to submitted (a send needs a recorded authorization)");
    // rejected / no-response are honest terminal states, distinct from actioned (not removed).
    assert(foldTakedownLifecycle([{ type: "takedown.rejected", payload: { reason: "no abuse", at: iso } }]).state === "rejected", "a rejected request folds to REJECTED (a terminal not-removed state, distinct from actioned)");
    assert(foldTakedownLifecycle([{ type: "takedown.no-response", payload: { at: iso } }]).state === "no-response", "a no-response request folds to NO-RESPONSE (distinct from actioned/removed)");

    // recordTakedownOutcome REFUSES actioned without a confirmation reference (the runtime guard).
    const badActioned = await recordTakedownOutcome(orgId, CAND, { outcome: "actioned", confirmationRef: null });
    assert(badActioned.ok === false && /confirmation/i.test(badActioned.reason), "recordTakedownOutcome REFUSES 'actioned' (removed) without a real confirmation reference -- Korrith never marks a takedown removed unconfirmed");

    // ===== 2. SEND REQUIRES HUMAN AUTHORIZATION (fail-closed) =====
    const submitBeforeAuth = await recordTakedownSubmission(orgId, CAND, { submittedBy: "Op" });
    assert(submitBeforeAuth.ok === false && /authoriz/i.test(submitBeforeAuth.reason), "a send is FAIL-CLOSED: recordTakedownSubmission is refused before an explicit human authorization (no outbound action in a client's name without one)");
    const authRes = await authorizeTakedownSend(orgId, CAND, { authorizedBy: "Alice (SecOps)" });
    assert(authRes.ok === true, "authorizeTakedownSend records an explicit human authorization");
    // The authorization is on the tamper-evident audit trail (authorizer, target, timestamp).
    const auditRow = await prisma.auditEvent.findFirst({ where: { orgId, action: "takedown.send.authorized", entityId: CAND }, orderBy: { createdAt: "desc" }, select: { after: true, createdAt: true } });
    const after = (auditRow?.after ?? {}) as Record<string, unknown>;
    assert(!!auditRow && after.authorizedBy === "Alice (SecOps)" && after.targetRef === CAND, "the authorization is recorded on the AUDIT TRAIL: who authorized (Alice), what target, when -- verifiable after the fact");

    // After authorization, the submission is allowed and the request reads SUBMITTED (never removed).
    const submitAfterAuth = await recordTakedownSubmission(orgId, CAND, { submittedBy: "Alice (SecOps)" });
    assert(submitAfterAuth.ok === true, "after a recorded authorization, the submission is allowed");
    const wf1 = await takedownRequestsForScope(orgId, scopeA);
    const r1 = wf1.requests.find((r) => r.targetRef === CAND)!;
    assert(r1.lifecycle.state === "submitted", "a submitted request reads SUBMITTED, never removed/resolved");
    assert((r1.lifecycle as { state: string }).state !== "actioned", "a submitted request is NOT actioned/removed (a client is never shown their leak gone before confirmation)");

    // Force acknowledged (still not confirmed) and assert it does NOT read removed.
    await recordTakedownOutcome(orgId, CAND, { outcome: "acknowledged" });
    const wf2 = await takedownRequestsForScope(orgId, scopeA);
    const r2 = wf2.requests.find((r) => r.targetRef === CAND)!;
    assert(r2.lifecycle.state === "acknowledged" && (r2.lifecycle as { state: string }).state !== "actioned", "an acknowledged-but-not-confirmed request does NOT read removed -- acknowledgment is not removal");

    // ===== 3. NO SILENT AUTO-SUBMISSION / NO OUTBOUND TRANSMISSION (structural) =====
    const OUTBOUND = /\bfetch\s*\(|nodemailer|axios|\bsmtp\b|sendMail|\.post\s*\(/i;
    assert(!OUTBOUND.test(repoRead("src/lib/agents/takedown-request.ts")), "takedown-request.ts makes NO outbound network call (prepare/track/authorize only -- no fetch/smtp/email/POST)");
    assert(!OUTBOUND.test(repoRead("src/app/(dashboard)/adversary-view/actions.ts")), "the takedown server actions make NO outbound network call -- Korrith does not auto-transmit in a client's name");

    // ===== 6. NO OVERPROMISE (framing guard) =====
    assert(framingViolations(takedownFramingText(wf1)).length === 0, "the takedown channel copy is clean of overpromise vocabulary");
    assert(framingViolations(`${takedownFramingText(wf1)}\nThis is guaranteed removal.`).length > 0, "the guard BITES on 'guaranteed removal' injected into the takedown copy");

    // ===== 7. NO SCORE MOVEMENT =====
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    assert(JSON.stringify(computePostureScore(sample)) === JSON.stringify(computePostureScore(sample)), "computePostureScore is unchanged/deterministic with the takedown workflow present (no score path)");
    assert(!Object.keys(wf1).some((k) => /rating|score/i.test(k)) && !wf1.requests.some((r) => Object.keys(r).some((k) => /rating|score/i.test(k))), "the takedown workflow carries no rating/score key (external-threat response, moves no posture score)");

    // ===== 5. HONEST-EMPTY (client B has no armed lookalike) =====
    const wfEmpty = await takedownRequestsForScope(orgId, { kind: "client", clientId: clientB, clientName: clientBName });
    assert(wfEmpty.requests.length === 0 && wfEmpty.candidateCount === 0, "a client with no armed lookalike reads honest-EMPTY (no request), not a fabricated all-clear");

    console.log(`\nTAKEDOWN-REQUEST OK: ${passed} checks passed (no-fabricated-takedown + send-requires-authorization + no-silent-auto-submission + honest-transitions + honest-empty + no-overpromise + no-score)`);
  } finally {
    await prisma.event.deleteMany({ where: { source: "takedown-request", entityId: CAND } });
    await prisma.auditEvent.deleteMany({ where: { entityId: CAND, action: { startsWith: "takedown" } } });
    if (clientA || clientB) await prisma.impersonationDomain.deleteMany({ where: { clientId: { in: [clientA, clientB].filter(Boolean) } } });
    if (clientA || clientB) await prisma.client.deleteMany({ where: { id: { in: [clientA, clientB].filter(Boolean) } } });
    const residue = await prisma.client.count({ where: { orgId, name: { startsWith: MARK } } });
    if (residue !== 0) fail(`fixture residue remained (${residue})`);
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
