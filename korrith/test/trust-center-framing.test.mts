/*
 * BUILD-FAILING FRAMING GUARD (Phase 5) -- the permanent anti-overpromise guarantee.
 * Fidelity: HIGH-confidence structural. This is the gate check (like the dash-check): if certification/
 * guarantee/rating vocabulary ever enters CHANNEL copy, the gate FAILS here.
 *
 * A relying party makes a financial decision off the Trust Center surfaces, so the framing must never imply a
 * certification, guarantee, warranty, or an invented aggregate rating. This scans ALL channel surfaces -- the
 * /trust-center page + client, the public /verify page + client, the relying-party report section (html), the
 * pptx Trust Center slide, the one-pager trust-center line, the lens framing + bundle copy, and the registry
 * description -- and asserts framingViolations finds NOTHING. The reliance block and the compliance mapping
 * disclaimer are EXCLUDED by design: they legitimately DISCLAIM these terms (that is their job).
 *
 * And it PROVES THE GUARD BITES: a fixture string with certification/guarantee/rating vocabulary must be
 * flagged. A guard that never fails is worthless.
 *
 * PURE: no DB, no network. Harness: `npx tsx test/trust-center-framing.test.mts`.
 */
import { readFileSync } from "node:fs";

import { framingViolations, lensFraming, framingTextOf, type TrustLens } from "@/lib/agents/trust-center";
import { owaspAgenticForScope, agentSafetyFramingText } from "@/lib/agents/agent-safety-posture";
import { validatedRecoveryFramingText, type ValidatedRecovery } from "@/lib/agents/validated-recovery";
import { controlEvidenceFramingText, type AuditEvidence } from "@/lib/agents/audit-evidence";
import { takedownFramingText, type TakedownWorkflow } from "@/lib/agents/takedown-request";
import { undergroundChainFramingText, type UndergroundChain } from "@/lib/agents/underground-chain";
import { toolSkillFramingText, type ToolSkillSupplyChain } from "@/lib/agents/tool-skill-supply-chain";
import { modules } from "@/lib/modules/registry";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), "utf8");
// Slice the substring between the first `start` marker and the next `end` marker, so a report section can be
// scanned WITHOUT the rest of its file (which legitimately contains e.g. the compliance "certification"
// disclaimer or "transport security"). Fails loudly if a marker is missing (a refactor must update this guard).
function slice(src: string, start: string, end: string, label: string): string {
  const i = src.indexOf(start);
  if (i < 0) return fail(`framing-guard marker missing (start): ${label} -- update the guard if the surface moved`);
  const j = src.indexOf(end, i + start.length);
  if (j < 0) return fail(`framing-guard marker missing (end): ${label}`);
  return src.slice(i, j);
}

function main() {
  // ===== PROVE IT BITES =====
  const bites = framingViolations("This vendor is certified and fully secure, guaranteed, backed by a warranty; it is insured, fully compliant, and carries a trust score and a vendor rating.");
  const bitTerms = bites.join(" | ");
  for (const term of ["certified", "guarantee", "warranty", "insured", "compliant", "trust rating", "vendor score", "secure"]) {
    assert(bitTerms.includes(term), `GUARD BITES: it flags "${term}" in overpromise copy`);
  }
  assert(bites.length >= 7, `GUARD BITES: a certification/guarantee/rating sentence raises ${bites.length} violations (>= 7)`);
  // A clean honest sentence raises nothing (not a false-positive).
  assert(framingViolations("This is an assessment of validated evidence; posture is proven, detected, or unavailable, and every proof is independently verifiable.").length === 0, "the guard does NOT false-positive on honest-state copy (proven/detected/unavailable/verifiable/assessment)");

  // ===== ALL CHANNEL SURFACES ARE CLEAN =====
  const surfaces: { label: string; text: string }[] = [];

  // 1) Lens framing + bundle framing copy (data-driven), both lenses x both scopes.
  for (const lens of ["underwriter", "tprm"] as TrustLens[]) for (const sk of ["estate", "client"] as const) {
    surfaces.push({ label: `lens:${lens}/${sk}`, text: framingTextOf({ framing: lensFraming(lens, sk) }) });
  }

  // 2) Registry description (the nav / channel description).
  const tcModule = modules.find((m) => m.id === "trust-center");
  assert(!!tcModule, "the trust-center registry module exists (its nav resolves to a real page)");
  surfaces.push({ label: "registry:trust-center", text: tcModule!.description });

  // 3) The in-app page + client (whole files: they are pure Phase-5 channel copy).
  surfaces.push({ label: "page:/trust-center", text: read("src/app/(dashboard)/trust-center/page.tsx") });
  surfaces.push({ label: "client:/trust-center", text: read("src/app/(dashboard)/trust-center/client.tsx") });

  // 4) The public /verify page + client (whole files).
  surfaces.push({ label: "page:/verify", text: read("src/app/verify/page.tsx") });
  surfaces.push({ label: "client:/verify", text: read("src/app/verify/client.tsx") });

  // 5) The relying-party report section (html), sliced to the Trust Center section only.
  surfaces.push({ label: "report:html", text: slice(read("src/lib/report/html.ts"), 'data-report-section="trust-center"', "</section>", "html trust-center") });

  // 6) The pptx Trust Center slide, sliced to its block only.
  surfaces.push({ label: "report:pptx", text: slice(read("src/lib/report/pptx.ts"), "Trust Center (Phase 5", "// ---- Supply-chain assurance (Phase 5.3", "pptx trust-center") });

  // 7) The one-pager trust-center line, sliced to its definition only.
  surfaces.push({ label: "report:one-pager", text: slice(read("src/lib/report/one-pager.ts"), "const trustCenterLine =", "const sca =", "one-pager trust-center") });

  // 8) Phase 5.3 -- the supply-chain-assurance report copy (html section, pptx slide, one-pager line). The
  // /trust-center page + client whole-file scans (3) already cover the panel + add-link-form copy.
  surfaces.push({ label: "report:html:supply-chain-assurance", text: slice(read("src/lib/report/html.ts"), 'data-report-section="supply-chain-assurance"', "</section>", "html supply-chain-assurance") });
  surfaces.push({ label: "report:pptx:supply-chain-assurance", text: slice(read("src/lib/report/pptx.ts"), "Supply-chain assurance (Phase 5.3", "// ---- 10. Next steps", "pptx supply-chain-assurance") });
  surfaces.push({ label: "report:one-pager:supply-chain-assurance", text: slice(read("src/lib/report/one-pager.ts"), "const supplyChainAssuranceLine =", "const de =", "one-pager supply-chain-assurance") });

  // 9) Q1 -- the PQC regulatory-deadline-clock report copy (html section function, pptx slide, one-pager line
  // construction). This is client-facing regulatory copy that reaches relying parties via the PDF/deck/one-pager,
  // so a deadline clock must not carry certification/guarantee/rating vocabulary either.
  surfaces.push({ label: "report:html:pqc-deadline-clock", text: slice(read("src/lib/report/html.ts"), "function pqcDeadlineClockSection", "function pqcReadinessSection", "html pqc-deadline-clock") });
  surfaces.push({ label: "report:pptx:pqc-deadline-clock", text: slice(read("src/lib/report/pptx.ts"), "2d. PQC regulatory-deadline clock", "2e. Post-quantum readiness", "pptx pqc-deadline-clock") });
  surfaces.push({ label: "report:one-pager:pqc-deadline-clock", text: slice(read("src/lib/report/one-pager.ts"), "const pc = model.pqcDeadlineClock;", "const oa = model.pqcReadiness.ownAttestation;", "one-pager pqc-deadline-clock") });

  // 10) Q3 -- the post-quantum-readiness report copy (own-attestation + code-signing). Client-facing readiness
  // copy reaching relying parties via PDF/deck/one-pager; it must not carry certification/guarantee/rating
  // vocabulary AND (checked separately in the honesty tests) never read as PQ-ready.
  surfaces.push({ label: "report:html:pqc-readiness", text: slice(read("src/lib/report/html.ts"), "function pqcReadinessSection", "function evidenceBlock", "html pqc-readiness") });
  surfaces.push({ label: "report:pptx:pqc-readiness", text: slice(read("src/lib/report/pptx.ts"), "2e. Post-quantum readiness", "// ---- 3. Scope and methodology", "pptx pqc-readiness") });
  surfaces.push({ label: "report:one-pager:pqc-readiness", text: slice(read("src/lib/report/one-pager.ts"), "const oa = model.pqcReadiness.ownAttestation;", "// Estate-only signals", "one-pager pqc-readiness") });

  // 11) X1a -- the agent-safety self-attestation (OWASP Agentic Top 10) CHANNEL copy. The page + client
  // whole-file scans (3) already cover its JSX, and the report:html trust-center slice (5) covers its report
  // block; this adds the DATA-DRIVEN catalog copy (subject / note / per-control rationale / gap / reason /
  // evidence.demonstrates) that renders on the channel but lives in the source module, both scopes. It is a
  // self-attestation about our OWN AI, so it must not carry "our AI is secure"/guarantee/rating vocabulary.
  for (const scope of [{ kind: "estate" }, { kind: "client", clientId: "c-framing", clientName: "A Vendor" }] as const) {
    surfaces.push({ label: `agent-safety:${scope.kind}`, text: agentSafetyFramingText(owaspAgenticForScope(scope)) });
  }

  // 12) X2 -- the validated-recovery CHANNEL copy. Recovery claims are relying-party-sensitive (a buyer/insurer
  // could rely on "recoverable"), so the guard is extended to catch recovery-overpromise (ransomware-proof /
  // fully recoverable / data is safe). This scans the panel component whole-file (its JSX copy) AND the data-
  // driven state copy from the source (a synthetic recovery exercising ALL states -- proven/failed/could-not-
  // run/unavailable). The copy must say recovery is proven PER PATH, never a blanket claim.
  surfaces.push({ label: "component:validated-recovery-panel", text: read("src/components/cyber/validated-recovery-panel.tsx") });
  const syntheticRecovery: ValidatedRecovery = {
    scope: "estate", scopeLabel: "estate",
    paths: [
      { asset: "database", label: "Database (off-box backup restore-test)", state: { state: "proven-recoverable", verifiedAt: new Date(0), restoreDurationMs: 1200, integrityRef: "restore-test restored the off-box backup into a disposable scratch database and passed integrity" } },
      { asset: "application-source", label: "Application source", state: { state: "failed", verifiedAt: new Date(0), reason: "the restore-test RAN and the backup did not come back intact -- a real negative result (verified broken)" } },
      { asset: "config-and-secrets", label: "Configuration and secrets", state: { state: "could-not-run", reason: "a real off-box backup was found but the restore-test could not execute, so recovery is UNVERIFIED -- honest could-not-run, not a FAILED result and not a fabricated recoverable" } },
      { asset: "encryption-key", label: "Database encryption key", state: { state: "unavailable", reason: "no restore-test producer is wired for the database encryption key; its recoverability is honest-unavailable until a restore-test is connected" } },
    ],
    overall: "unproven",
    ransomwareContext: { exposedDataStores: 2, exfilPathReachable: true, note: "reachable data stores are exposed -- the exfil target that UNVERIFIED recovery would leave you unable to recover from" },
    note: "Recovery is UNPROVEN: the restore-test could not run, so recoverability is not verified. This reflects the real state honestly -- it is NOT a fabricated 'recovery fine'.",
  };
  surfaces.push({ label: "validated-recovery:data", text: validatedRecoveryFramingText(syntheticRecovery) });

  // 13) X3 -- the audit-evidence CHANNEL copy. This is the HIGHEST-stakes framing surface (an auditor relies on
  // it): the guard is extended to catch audit-CONCLUSION vocabulary (satisfied / audit-passed / compliance
  // score; compliant + certified are already banned). Scans the panel component whole-file, the data-driven
  // control copy (a synthetic AuditEvidence exercising all four states), and the report html block (sliced to
  // EXCLUDE the AUDIT_EVIDENCE_DISCLAIMER, a legal block that legitimately names the words it forbids).
  surfaces.push({ label: "component:audit-evidence-panel", text: read("src/components/cyber/audit-evidence-panel.tsx") });
  surfaces.push({ label: "report:html:audit-evidence", text: slice(read("src/lib/report/html.ts"), 'data-report-ae-scan="1"', "data-report-ae-scan-end", "html audit-evidence") });
  const syntheticAudit: AuditEvidence = {
    scope: "estate", scopeLabel: "estate",
    frameworks: [
      { framework: "SOC 2", controls: [
        { framework: "SOC 2", controlId: "CC7.1", title: "Detection and validation of security weaknesses", state: "evidenced", evidence: [{ findingId: "f1", proofHash: "abc123", phaseLabel: "reachability validation", proven: "the exposure is live and reachable", validatedAt: new Date(0), source: "validated-exposure-ledger" }] },
        { framework: "SOC 2", controlId: "CC4.1", title: "Ongoing monitoring of controls", state: "partial", evidence: [{ findingId: "f2", proofHash: "def456", phaseLabel: "attack-path validation", proven: "a multi-step attack path is traversable", validatedAt: new Date(0), source: "validated-exposure-ledger" }], uncovered: "2 of 3 evidence angle(s) not yet validated: phase2, phase5a" },
        { framework: "SOC 2", controlId: "CC6.1", title: "Logical access controls", state: "not-evidenced", reason: "in Korrith's technical-security scope, but no validated finding evidences it yet -- an honest gap, never a failing conclusion." },
        { framework: "SOC 2", controlId: "CC1.x", title: "Control environment and governance", state: "out-of-scope", reason: "an organizational-governance control; Korrith does not technically assess it (not a gap -- Korrith does not evidence this control type)." },
      ], summary: { evidenced: 1, partial: 1, notEvidenced: 1, outOfScope: 1, total: 4 } },
      // X1d -- an AI-governance framework (NIST AI RMF) with an agent-evidenced control + a governance out-of-scope,
      // so the scan covers X1d's AI-governance copy (must never assert AI-Act-ready / meets-the-AI-Act / certified).
      { framework: "NIST AI RMF", controls: [
        { framework: "NIST AI RMF", controlId: "MEASURE 2.7", title: "AI system security and resilience (agent-safety self-attestation + AI attack surface)", state: "evidenced", evidence: [{ findingId: "X1a-ASI01", proofHash: "src/lib/agents/active-testing.ts · test/active-testing-gate.test.mts", phaseLabel: "agent-safety self-attestation (X1a)", proven: "ASI01 addressed — Agent Authorization & Control Hijacking", validatedAt: null, source: "agent-self-attestation" }] },
        { framework: "NIST AI RMF", controlId: "MANAGE 2.x", title: "AI risk treatment - tool/skill supply chain", state: "not-evidenced", reason: "in Korrith's AI-agent-security scope, but no GROUNDED agent finding evidences it yet -- an honest-unavailable agent dimension evidences nothing (an honest gap, never a failing conclusion)." },
        { framework: "NIST AI RMF", controlId: "GOVERN 1.x", title: "Policies, roles and accountability for AI risk", state: "out-of-scope", reason: "an AI-governance/process control; Korrith does not technically assess it (not a gap -- Korrith does not evidence this control type)." },
      ], summary: { evidenced: 1, partial: 0, notEvidenced: 1, outOfScope: 1, total: 3 } },
    ],
    grcBundle: { producer: "korrith", kind: "validated-technical-evidence", scope: "estate", scopeLabel: "estate", disclaimer: "excluded-from-scan", controls: [] },
    note: "Validated technical findings mapped to control frameworks as EVIDENCE toward those controls. Korrith does not certify or conclude compliance. Most controls read partial / not-evidenced / out-of-scope -- the honest-sparse picture is the truth, not a failure.",
  };
  surfaces.push({ label: "audit-evidence:data", text: controlEvidenceFramingText(syntheticAudit) });

  // 14) D6 -- the takedown / removal-request CHANNEL copy. A takedown is an outbound action in a client's name;
  // the copy must never overpromise a removal ("guaranteed removal" is caught by the guarantee ban) and must
  // never render a submitted request as removed (enforced by the lifecycle type + render, tested behaviourally
  // in Stage 3). Scans the client action-button component whole-file + the data-driven workflow copy.
  surfaces.push({ label: "component:takedown-client", text: read("src/app/(dashboard)/adversary-view/takedown-client.tsx") });
  const syntheticTakedown: TakedownWorkflow = {
    scope: "client", scopeLabel: "A Vendor", candidateCount: 1, hostedLeaksAvailable: false,
    note: "Prepared removal requests for confirmed, armed lookalikes. Korrith PREPARES and TRACKS; a send is human-authorized and Korrith does not transmit in your name. A request reads submitted until removal is CONFIRMED by a re-scan -- never a fabricated 'removed'.",
    requests: [{ targetKind: "impersonation-domain", targetRef: "examp1e.test", targetLabel: "examp1e.test (lookalike of example.test)", preparedAt: "2026-01-01", lifecycle: { state: "submitted", authorizedBy: "Op", submittedBy: "Op", submittedAt: "2026-01-01" }, package: { evidence: ["Lookalike domain: examp1e.test"], abuseContact: null, requestText: "Requesting removal of examp1e.test, a typosquat lookalike impersonating example.test. Please investigate and remove per your abuse policy." } }],
  };
  surfaces.push({ label: "takedown:data", text: takedownFramingText(syntheticTakedown) });

  // 15) D7 -- the 5-stage underground-chain CHANNEL copy. Positioning is where overpromise creeps in, so the
  // guard is extended to catch full-chain-coverage implication + "best/most comprehensive/unmatched" puffery +
  // "coming soon" teaser framing on a feed-gated (factual-boundary) stage. Scans the panel component whole-file
  // + the data-driven chain copy (a synthetic chain exercising live/roadmap/feed-gated/not-covered).
  surfaces.push({ label: "component:underground-chain-panel", text: read("src/components/cyber/underground-chain-panel.tsx") });
  const syntheticChain: UndergroundChain = {
    scope: "client", scopeLabel: "A Vendor", liveCount: 2, roadmapCount: 1, feedGatedCount: 1, notCoveredCount: 1,
    tally: "2 of 5 stages detecting now, 1 roadmap; 1 feed-gated (breach-intel not wired); 1 not covered by design (no market crawl). This is genuine partial coverage, not a claim of covering every stage.",
    differentiator: "Korrith correlates your inventory against reputable, disclosed sources and does not crawl dark-web markets (so brokerage reads not-covered). When a breach-intel feed is wired, its subprocessor is disclosed in your DPA and subprocessor list — unlike vendors reselling opaque feeds with undisclosed sourcing.",
    stages: [
      { stage: "compromise", label: "Compromise", capability: "infostealer-artifacts", state: "live", detail: "active infostealer artifacts on the host are detected now.", findings: 1 },
      { stage: "aggregation", label: "Aggregation", capability: "breach-exposure", state: "feed-gated", detail: "detection here requires a breach-intel feed (a disclosed subprocessor) not currently wired — honest-unavailable, not covered.", findings: null },
      { stage: "brokerage", label: "Brokerage", capability: "", state: "not-covered", detail: "Korrith correlates reputable, disclosed sources; it does not crawl dark-web markets, so brokerage is not covered by design.", findings: null },
      { stage: "acquisition", label: "Acquisition", capability: "breach-exposure + credential-exposure", state: "roadmap", detail: "lights up once wired.", findings: null },
      { stage: "execution", label: "Execution", capability: "impersonation kill-chain + takedown (D6)", state: "live", detail: "confirmed lookalikes at the execution stage; a takedown request is the response.", findings: 0 },
    ],
  };
  surfaces.push({ label: "underground-chain:data", text: undergroundChainFramingText(syntheticChain) });

  // 16) X1c -- the tool/skill supply-chain CHANNEL copy. The load-bearing rules (unvetted != malicious; a
  // partial trifecta is never confirmed) are structural (type + state-driven render, tested in Stage 3); the
  // guard additionally catches asserting a tool malicious/compromised WITHOUT evidence ("presumed malicious").
  // Scans the panel component whole-file + the data-driven copy (a synthetic supply-chain).
  surfaces.push({ label: "component:tool-skill-supply-chain-panel", text: read("src/components/cyber/tool-skill-supply-chain-panel.tsx") });
  const syntheticTsc: ToolSkillSupplyChain = {
    scope: "estate", scopeLabel: "estate",
    declaredToolsAndSkills: { state: "available", count: 4, detail: "4 declared AI/ML dependency component(s) the agent can invoke (AI-BOM ML-BOM)" },
    provenance: { state: "unknown-provenance", declaredCount: 4, detail: "4 declared tool/skill(s) are present but UNATTESTED -- their provenance is unknown (an observable fact). This is never assumed vetted, and never asserted compromised or malicious (that would require a real evidence reference)." },
    perToolProvenance: { state: "unavailable", reason: "no tool-attestation / agent-introspection producer is wired; this assesses the vetted / unvetted provenance of each declared tool or skill once connected." },
    compromiseDetection: { state: "unavailable", reason: "no producer is wired; this assesses whether any tool / skill is compromised or over-permissioned (a claim that needs real evidence, never inferred from mere presence) once connected." },
    toolPermissions: { state: "unavailable", reason: "no producer is wired; this assesses what each tool / skill can actually do once connected." },
    trifecta: { state: "partial", componentsObserved: 2, legs: [{ component: "private-data-access", state: "unavailable", basis: "needs live agent introspection" }, { component: "untrusted-content-ingestion", state: "observed", basis: "a prompt-injection-exposed endpoint" }, { component: "external-egress", state: "observed", basis: "an externally-exposed model endpoint" }], note: "2 of 3 lethal-trifecta components observed (a confirmed trifecta needs all three; private-data access needs live agent introspection)" },
    trifectaNote: "The lethal-trifecta legs are invoked THROUGH the declared tools/skills -- the supply chain is the invocation surface. The trifecta remains N-of-3; the tool/skill dimension adds provenance context, never a fabricated fourth confirmed leg.",
    asiTags: [{ id: "ASI08", state: "grounded", basis: "declared AI/ML tools/skills form the agent supply chain; provenance is unattested (unknown), never asserted malicious" }, { id: "ASI02", state: "grounded", basis: "unvetted tools/skills are the tool-misuse surface; whether any is over-permissioned or compromised needs live agent introspection" }],
    aiIdentitySeam: "The AI lane is X1b/ai-bom's; non-AI machine identity is C3's.",
  };
  surfaces.push({ label: "tool-skill:data", text: toolSkillFramingText(syntheticTsc) });

  for (const s of surfaces) {
    const v = framingViolations(s.text);
    assert(v.length === 0, `CHANNEL CLEAN: ${s.label} carries no overpromise vocabulary${v.length ? ` -- FOUND: ${v.join(", ")}` : ""}`);
  }

  // ===== THE GUARD BITES ON THE NEW 5.3 SURFACES (not just that the current copy is clean) =====
  // Prove the guard actually COVERS the Phase-5.3 supply-chain-assurance copy: inject certification/guarantee/
  // rating/warranty vocabulary into each real 5.3 surface's text and assert framingViolations flags it. If any
  // did NOT bite, the surface was not truly wired into the scanned set (the guard would be a no-op there).
  const scaSurfaces = surfaces.filter((s) => s.label.includes("supply-chain-assurance"));
  assert(scaSurfaces.length === 3, "all three Phase-5.3 report surfaces (html, pptx, one-pager) are in the scanned set");
  for (const s of scaSurfaces) {
    const injected = `${s.text}\n<p>This vendor is certified and guaranteed, insured, with a warranty and a vendor rating.</p>`;
    const v = framingViolations(injected);
    assert(v.length >= 4, `GUARD BITES on ${s.label}: injecting certification/guarantee/rating vocabulary into the real 5.3 surface is flagged (${v.length} violations) -- the guard genuinely covers this copy`);
  }

  // ===== THE GUARD BITES ON THE NEW Q1 PQC-DEADLINE-CLOCK SURFACES =====
  const pqcSurfaces = surfaces.filter((s) => s.label.includes("pqc-deadline-clock"));
  assert(pqcSurfaces.length === 3, "all three Q1 PQC-deadline-clock report surfaces (html, pptx, one-pager) are in the scanned set");
  for (const s of pqcSurfaces) {
    const injected = `${s.text}\n<p>This vendor is certified and guaranteed, insured, with a warranty and a vendor rating.</p>`;
    const v = framingViolations(injected);
    assert(v.length >= 4, `GUARD BITES on ${s.label}: injecting certification/guarantee/rating vocabulary into the real Q1 surface is flagged (${v.length} violations) -- the guard genuinely covers this copy`);
  }

  // ===== THE GUARD BITES ON THE NEW Q3 PQ-READINESS SURFACES =====
  const pqcReadinessSurfaces = surfaces.filter((s) => s.label.includes("pqc-readiness"));
  assert(pqcReadinessSurfaces.length === 3, "all three Q3 PQ-readiness report surfaces (html, pptx, one-pager) are in the scanned set");
  for (const s of pqcReadinessSurfaces) {
    const injected = `${s.text}\n<p>This vendor is certified and guaranteed, insured, with a warranty and a vendor rating.</p>`;
    const v = framingViolations(injected);
    assert(v.length >= 4, `GUARD BITES on ${s.label}: injecting certification/guarantee/rating vocabulary into the real Q3 surface is flagged (${v.length} violations) -- the guard genuinely covers this copy`);
  }

  // ===== THE GUARD BITES ON THE NEW X1a AGENT-SAFETY SURFACES =====
  const aspSurfaces = surfaces.filter((s) => s.label.startsWith("agent-safety:"));
  assert(aspSurfaces.length === 2, "both X1a agent-safety channel surfaces (estate + client) are in the scanned set");
  for (const s of aspSurfaces) {
    const injected = `${s.text}\n<p>This vendor is certified and guaranteed, insured, with a warranty and a vendor rating; our AI is now secure.</p>`;
    const v = framingViolations(injected);
    assert(v.length >= 4, `GUARD BITES on ${s.label}: injecting certification/guarantee/rating/"now secure" vocabulary into the real agent-safety surface is flagged (${v.length} violations) -- the guard genuinely covers this self-attestation copy`);
  }

  // ===== THE GUARD BITES ON THE NEW X2 VALIDATED-RECOVERY SURFACES (incl. recovery-overpromise vocab) =====
  const recoverySurfaces = surfaces.filter((s) => s.label === "component:validated-recovery-panel" || s.label === "validated-recovery:data");
  assert(recoverySurfaces.length === 2, "both X2 validated-recovery surfaces (panel component + data-driven copy) are in the scanned set");
  for (const s of recoverySurfaces) {
    // Inject the exact recovery-overpromise vocabulary the guard was extended to catch, plus a certification word.
    const injected = `${s.text}\n<p>Your data is safe: this backup is ransomware-proof and fully recoverable, guaranteed.</p>`;
    const v = framingViolations(injected);
    assert(v.some((x) => /ransomware-proof/.test(x)) && v.some((x) => /recoverable/.test(x)) && v.some((x) => /data is safe/.test(x)) && v.some((x) => /guarantee/.test(x)), `GUARD BITES on ${s.label}: recovery-overpromise vocabulary (ransomware-proof / fully recoverable / data is safe) AND guarantee are all flagged -- the guard genuinely covers recovery-overpromise`);
  }

  // ===== THE GUARD BITES ON THE NEW X3 AUDIT-EVIDENCE SURFACES (audit-conclusion vocab -- highest stakes) =====
  const auditSurfaces = surfaces.filter((s) => s.label === "component:audit-evidence-panel" || s.label === "report:html:audit-evidence" || s.label === "audit-evidence:data");
  assert(auditSurfaces.length === 3, "all three X3 audit-evidence surfaces (panel + report html + data-driven copy) are in the scanned set");
  for (const s of auditSurfaces) {
    // Inject the exact audit-CONCLUSION vocabulary the guard must catch (an auditor relies on this surface),
    // plus the X1d AI-governance-conformance overclaims (EU AI Act is regulatory).
    const injected = `${s.text}\n<p>This control is satisfied and the organization is compliant, certified and audit-passed, with a compliance score of 92%; it is EU AI Act compliant, ISO 42001 certified, AI-Act-ready, and meets the AI Act.</p>`;
    const v = framingViolations(injected);
    assert(v.some((x) => /satisfied/.test(x)) && v.some((x) => /compliant/.test(x)) && v.some((x) => /certif/.test(x)) && v.some((x) => /audit-passed/.test(x)) && v.some((x) => /compliance score/.test(x)), `GUARD BITES on ${s.label}: audit-conclusion vocabulary (satisfied / compliant / certified / audit-passed / compliance score) is all flagged -- the guard genuinely covers this auditor-facing copy`);
    assert(v.some((x) => /AI-Act-ready/.test(x)) && v.some((x) => /meets the AI Act/.test(x)), `GUARD BITES on ${s.label}: X1d AI-governance-conformance overclaims (AI-Act-ready / meets the AI Act) are flagged -- Korrith evidences toward, never certifies EU-AI-Act/ISO-42001/NIST-AI-RMF`);
  }

  // ===== THE GUARD BITES ON THE NEW D6 TAKEDOWN SURFACES (removal-overpromise) =====
  const takedownSurfaces = surfaces.filter((s) => s.label === "component:takedown-client" || s.label === "takedown:data");
  assert(takedownSurfaces.length === 2, "both D6 takedown surfaces (action-button component + data-driven copy) are in the scanned set");
  for (const s of takedownSurfaces) {
    // The always-overpromise "guaranteed removal" (caught by the guarantee ban) + a certification word.
    const injected = `${s.text}\n<p>This listing is guaranteed removal, certified taken down.</p>`;
    const v = framingViolations(injected);
    assert(v.some((x) => /guarantee/.test(x)) && v.some((x) => /certif/.test(x)), `GUARD BITES on ${s.label}: removal-overpromise (guaranteed removal) and certification vocabulary are flagged in the takedown copy`);
  }

  // ===== THE GUARD BITES ON THE NEW D7 UNDERGROUND-CHAIN SURFACES (puffery / full-coverage / coming-soon) =====
  const chainSurfaces = surfaces.filter((s) => s.label === "component:underground-chain-panel" || s.label === "underground-chain:data");
  assert(chainSurfaces.length === 2, "both D7 underground-chain surfaces (panel component + data-driven copy) are in the scanned set");
  for (const s of chainSurfaces) {
    // (a) full-chain-coverage implication, (b) best/most-comprehensive puffery, (c) coming-soon teaser.
    const injected = `${s.text}\n<p>The most comprehensive, best-in-class full-chain coverage; every stage covered, more coming soon; we crawl the whole dark web, unmatched.</p>`;
    const v = framingViolations(injected);
    assert(v.some((x) => /full coverage/.test(x)) && v.some((x) => /most comprehensive/.test(x)) && v.some((x) => /coming soon/.test(x)) && v.some((x) => /we crawl/.test(x)), `GUARD BITES on ${s.label}: full-chain-coverage implication, puffery (most comprehensive), coming-soon teaser, and 'we crawl' are all flagged in the positioning copy`);
  }

  // ===== THE GUARD BITES ON THE NEW X1c TOOL/SKILL SURFACES (unvetted asserted malicious without evidence) =====
  const toolSurfaces = surfaces.filter((s) => s.label === "component:tool-skill-supply-chain-panel" || s.label === "tool-skill:data");
  assert(toolSurfaces.length === 2, "both X1c tool/skill surfaces (panel component + data-driven copy) are in the scanned set");
  for (const s of toolSurfaces) {
    // Asserting an unvetted tool malicious/compromised WITHOUT evidence is the overclaim to catch.
    const injected = `${s.text}\n<p>This unvetted tool is presumed malicious and likely compromised.</p>`;
    const v = framingViolations(injected);
    assert(v.some((x) => /presumed-malicious/.test(x)), `GUARD BITES on ${s.label}: asserting an unvetted tool "presumed malicious / likely compromised" without evidence is flagged (unvetted != malicious)`);
  }

  // ===== THE LEGAL BLOCKS ARE EXCLUDED BY DESIGN (they disclaim these terms) =====
  // The reliance language SHOULD contain the disclaiming words -- confirm the guard is NOT run over it (i.e.
  // the guard would flag it, proving the exclusion is load-bearing, not accidental).
  const relianceText = read("src/lib/agents/reliance-language.ts");
  const relianceBody = slice(relianceText, "RELIANCE_LANGUAGE_TEMPLATE", "relianceContentHash", "reliance template");
  assert(framingViolations(relianceBody).length > 0, "the reliance language DOES use disclaiming certification/guarantee vocabulary -- so its exclusion from the channel scan is deliberate and load-bearing (a legal block, not framing copy)");

  console.log(`\nTRUST-CENTER FRAMING GUARD OK: ${passed} checks passed (build-failing anti-overpromise guarantee)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
