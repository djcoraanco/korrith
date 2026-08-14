import type { Severity } from "@prisma/client";

import type { ActiveScope } from "@/lib/profile";
import { buildAssuranceLedger, type LedgerProofEntry } from "@/lib/agents/validated-exposure-assurance";

/*
 * Compliance-grade validation evidence packs. This PACKAGES the Phase 6 validated-exposure ledger into
 * framework-specific, auditor-ready evidence packs (SOC 2, ISO 27001, PCI DSS, HIPAA): per the selected
 * framework's control references, the REAL validated exposures from the ledger that evidence each
 * control, with a proof hash and a trace to the real finding.
 *
 * THE LINE (load-bearing honesty):
 *   - ONLY real validated evidence: every pack item is a Phase 6 ledger entry (a confirmed_live or
 *     emulated_benign_proof finding). Nothing is invented; nothing is assumed.
 *   - MAPPING, NOT CERTIFICATION: the pack MAPS evidence to control references. Korrith maps evidence to
 *     controls; it does not certify, attest or audit compliance. The disclaimer says so on every pack.
 *   - HONEST-EMPTY: a control with no matching validated evidence reads "no-evidence" (a gap), NEVER
 *     "satisfied". A pack with no validated evidence at all is honest-empty.
 *   - SCOPE-GROUNDED + PER-SCOPE PARITY: the ledger is read scope-bound (a client sees only its own
 *     validated exposures), and a pack is built the same way on both profiles.
 *
 * Read-only: it runs no active test, invokes no engine/provider/gate, and records nothing.
 */

export const EVIDENCE_PACK_FRAMEWORKS = ["SOC 2", "ISO 27001", "PCI DSS", "HIPAA"] as const;
export type EvidencePackFramework = (typeof EVIDENCE_PACK_FRAMEWORKS)[number];

export function isEvidencePackFramework(s: string): s is EvidencePackFramework {
  return (EVIDENCE_PACK_FRAMEWORKS as readonly string[]).includes(s);
}

// A stable slug per framework, for the download route and filenames (framework names carry spaces).
const FRAMEWORK_SLUG: Record<EvidencePackFramework, string> = { "SOC 2": "soc2", "ISO 27001": "iso27001", "PCI DSS": "pci-dss", "HIPAA": "hipaa" };
export function frameworkSlug(fw: EvidencePackFramework): string { return FRAMEWORK_SLUG[fw]; }
export function frameworkFromSlug(slug: string): EvidencePackFramework | null {
  const entry = (Object.entries(FRAMEWORK_SLUG) as [EvidencePackFramework, string][]).find(([, s]) => s === slug.toLowerCase());
  return entry ? entry[0] : null;
}

// The mapping-not-certification disclaimer carried on every pack. Load-bearing: Korrith MAPS evidence
// to control references; it does not certify, attest or audit compliance.
export const MAPPING_DISCLAIMER =
  "This evidence pack MAPS Korrith's validated-exposure evidence to the referenced control framework. It is a mapping for audit support, NOT a certification, attestation or audit of compliance: Korrith maps evidence to controls, it does not certify compliance. Controls with no matching validated evidence are shown as a gap (no-evidence), never as satisfied. Every item traces to a real validated finding in the Phase 6 ledger.";

// A control reference and the validation phases whose evidence supports it. The phases are the SAME
// internal phase ids the Phase 6 ledger uses (phase2 reachability, phase3 credential/access, phase4
// attack-path, phase5 adversary emulation, phase5a exploit validation). A control is evidenced only by a
// real validated exposure of a supporting phase; a curated, defensible mapping, never a fabricated one.
type PackControlDef = { id: string; title: string; phases: string[] };

const FRAMEWORK_CONTROLS: Record<EvidencePackFramework, { label: string; controls: PackControlDef[] }> = {
  "SOC 2": {
    label: "SOC 2 (Trust Services Criteria)",
    controls: [
      { id: "CC4.1", title: "Monitoring of controls - ongoing evaluation of control effectiveness", phases: ["phase2", "phase3", "phase4", "phase5a"] },
      { id: "CC7.1", title: "Detection and validation of security weaknesses (vulnerability identification)", phases: ["phase2", "phase3", "phase4", "phase5", "phase5a"] },
      { id: "CC7.2", title: "Monitoring for anomalies and security events (detection coverage)", phases: ["phase5"] },
      { id: "CC4.2", title: "Evaluation and communication of control deficiencies", phases: ["phase3", "phase4", "phase5a"] },
    ],
  },
  "ISO 27001": {
    label: "ISO/IEC 27001:2022 (Annex A)",
    controls: [
      { id: "A.8.8", title: "Management of technical vulnerabilities - validated exploitability", phases: ["phase2", "phase3", "phase4", "phase5a"] },
      { id: "A.8.29", title: "Security testing in development and acceptance", phases: ["phase2", "phase3", "phase5a"] },
      { id: "A.5.36", title: "Independent review of information security (adversary emulation)", phases: ["phase5"] },
      { id: "A.8.16", title: "Monitoring activities (detection of attack techniques)", phases: ["phase5"] },
    ],
  },
  "PCI DSS": {
    label: "PCI DSS v4.0",
    controls: [
      { id: "Req 11.3", title: "Internal and external penetration testing", phases: ["phase2", "phase3", "phase4", "phase5a"] },
      { id: "Req 11.4", title: "Penetration testing - exploitable vulnerabilities validated and corrected", phases: ["phase2", "phase3", "phase4", "phase5", "phase5a"] },
      { id: "Req 6.3", title: "Identify and address security vulnerabilities (exploitability)", phases: ["phase3", "phase5a"] },
      { id: "Req 11.5", title: "Detect and respond to intrusions (detection coverage)", phases: ["phase5"] },
    ],
  },
  "HIPAA": {
    label: "HIPAA Security Rule (45 CFR Part 164, Subpart C)",
    controls: [
      { id: "§164.308(a)(1)(ii)(A)", title: "Risk analysis - assess vulnerabilities to ePHI", phases: ["phase2", "phase3", "phase4", "phase5a"] },
      { id: "§164.308(a)(1)(ii)(B)", title: "Risk management - reduce identified risks (validated exploitability)", phases: ["phase3", "phase4", "phase5a"] },
      { id: "§164.308(a)(8)", title: "Evaluation - periodic technical evaluation of safeguards", phases: ["phase2", "phase3", "phase4", "phase5", "phase5a"] },
      { id: "§164.312(b)", title: "Audit controls - detection of access to ePHI systems", phases: ["phase5"] },
    ],
  },
};

export type EvidencePackItem = {
  findingId: string;
  title: string;
  severity: Severity;
  phaseLabel: string;
  proven: string;
  validatedAt: Date | null;
  validationStatus: string;
  proofHash: string;
};

export type EvidencePackControl = {
  controlId: string;
  title: string;
  status: "evidenced" | "no-evidence";
  itemCount: number;
  items: EvidencePackItem[];
};

export type EvidencePack = {
  framework: EvidencePackFramework;
  frameworkLabel: string;
  slug: string;
  scope: "estate" | "client";
  scopeLabel: string;
  disclaimer: string;
  controls: EvidencePackControl[];
  totalControls: number;
  evidencedControls: number;
  gapControls: number;
  itemCount: number;
  ledgerCount: number;
  empty: boolean;
};

function itemFromLedger(l: LedgerProofEntry): EvidencePackItem {
  return { findingId: l.findingId, title: l.title, severity: l.severity, phaseLabel: l.phaseLabel, proven: l.proven, validatedAt: l.validatedAt, validationStatus: l.validationStatus, proofHash: l.proofHash };
}

// Build one framework's evidence pack for a scope from the REAL Phase 6 ledger. Each control is
// evidenced only by validated exposures of a supporting phase; a control with none reads no-evidence
// (honest gap, never satisfied). Scope-bound (client-boundary-safe). Read-only.
export async function buildEvidencePack(orgId: string, scope: ActiveScope, framework: EvidencePackFramework): Promise<EvidencePack> {
  const ledger = await buildAssuranceLedger(orgId, scope);
  const def = FRAMEWORK_CONTROLS[framework];
  const controls: EvidencePackControl[] = def.controls.map((c) => {
    const items = ledger.filter((l) => c.phases.includes(l.phase)).map(itemFromLedger);
    return { controlId: c.id, title: c.title, status: items.length ? "evidenced" : "no-evidence", itemCount: items.length, items };
  });
  const evidencedControls = controls.filter((c) => c.status === "evidenced").length;
  const itemCount = controls.reduce((n, c) => n + c.itemCount, 0);
  return {
    framework,
    frameworkLabel: def.label,
    slug: FRAMEWORK_SLUG[framework],
    scope: scope.kind,
    scopeLabel: scope.kind === "client" ? scope.clientName : "estate",
    disclaimer: MAPPING_DISCLAIMER,
    controls,
    totalControls: controls.length,
    evidencedControls,
    gapControls: controls.length - evidencedControls,
    itemCount,
    ledgerCount: ledger.length,
    empty: ledger.length === 0,
  };
}

// All four framework packs for a scope, reading the scope-bound ledger ONCE. Used by the report-model
// summary and the operator pack index.
export async function buildAllEvidencePacks(orgId: string, scope: ActiveScope): Promise<EvidencePack[]> {
  const ledger = await buildAssuranceLedger(orgId, scope);
  return EVIDENCE_PACK_FRAMEWORKS.map((framework) => {
    const def = FRAMEWORK_CONTROLS[framework];
    const controls: EvidencePackControl[] = def.controls.map((c) => {
      const items = ledger.filter((l) => c.phases.includes(l.phase)).map(itemFromLedger);
      return { controlId: c.id, title: c.title, status: items.length ? "evidenced" : ("no-evidence" as const), itemCount: items.length, items };
    });
    const evidencedControls = controls.filter((c) => c.status === "evidenced").length;
    const itemCount = controls.reduce((n, c) => n + c.itemCount, 0);
    return {
      framework, frameworkLabel: def.label, slug: FRAMEWORK_SLUG[framework], scope: scope.kind,
      scopeLabel: scope.kind === "client" ? scope.clientName : "estate", disclaimer: MAPPING_DISCLAIMER,
      controls, totalControls: controls.length, evidencedControls, gapControls: controls.length - evidencedControls,
      itemCount, ledgerCount: ledger.length, empty: ledger.length === 0,
    };
  });
}

// The compact, parity-safe report-model summary: per framework, the evidenced / gap / total control
// counts and the evidenced item count. The same four frameworks on both profiles (parity), with
// scope-correct counts. Honest-empty when nothing has been validated.
export type CompliancePacksSummary = {
  disclaimer: string;
  empty: boolean;
  frameworks: { framework: string; frameworkLabel: string; slug: string; evidencedControls: number; gapControls: number; totalControls: number; itemCount: number }[];
};

export async function buildCompliancePacksSummary(orgId: string, scope: ActiveScope): Promise<CompliancePacksSummary> {
  const packs = await buildAllEvidencePacks(orgId, scope);
  return {
    disclaimer: MAPPING_DISCLAIMER,
    empty: packs.every((p) => p.empty),
    frameworks: packs.map((p) => ({ framework: p.framework, frameworkLabel: p.frameworkLabel, slug: p.slug, evidencedControls: p.evidencedControls, gapControls: p.gapControls, totalControls: p.totalControls, itemCount: p.itemCount })),
  };
}

// ---- auditor-ready document (HTML; rendered to PDF by the download route) -----------------------

function esc(s: string): string {
  return String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);
}
function sevWord(s: Severity): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

// Render the auditor-ready evidence pack as a standalone HTML document. The download route prints it to
// PDF via htmlToPdf. The disclaimer leads; each control lists its real evidence items (or an honest
// no-evidence gap); every item carries its proof hash and finding reference.
export function renderEvidencePackHtml(pack: EvidencePack, opts: { orgName: string; generatedAt: string }): string {
  const controlRows = pack.controls.map((c) => {
    const head = `<tr class="ctrl ${c.status}"><td><strong>${esc(c.controlId)}</strong></td><td>${esc(c.title)}</td><td>${c.status === "evidenced" ? `${c.itemCount} validated item${c.itemCount === 1 ? "" : "s"}` : "<em>no validated evidence (gap)</em>"}</td></tr>`;
    const items = c.items.map((it) => `<tr class="item"><td></td><td colspan="2"><span class="sev sev-${it.severity}">${esc(sevWord(it.severity))}</span> ${esc(it.title)} - <em>${esc(it.proven)}</em> (validated by ${esc(it.phaseLabel)}${it.validatedAt ? ` on ${esc(it.validatedAt.toISOString().slice(0, 10))}` : ""}; proof ${esc(it.proofHash)}; finding ${esc(it.findingId)})</td></tr>`).join("");
    return head + items;
  }).join("");

  const body = pack.empty
    ? `<p class="lead">No exposure has been actively validated for this scope yet, so this pack is honest-empty: every control reads no-evidence (a gap), never satisfied. Validate exposures through the gated Layer 3 capabilities to populate the pack.</p>`
    : `<p class="lead">${pack.evidencedControls} of ${pack.totalControls} referenced control${pack.totalControls === 1 ? "" : "s"} have matching validated evidence (${pack.itemCount} validated item${pack.itemCount === 1 ? "" : "s"}); ${pack.gapControls} read no-evidence (a gap).</p>
       <table class="pack"><thead><tr><th>Control</th><th>Reference</th><th>Evidence</th></tr></thead><tbody>${controlRows}</tbody></table>`;

  return `<!doctype html><html><head><meta charset="utf-8"><title>${esc(pack.frameworkLabel)} evidence pack - ${esc(pack.scopeLabel)}</title>
<style>body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#11181c;margin:40px;font-size:13px}h1{font-size:20px;margin:0 0 4px}h2{font-size:15px;margin:18px 0 6px}.sub{color:#52606d;margin:0 0 16px}.disclaimer{background:#fff7ed;border:1px solid #fdba74;border-radius:8px;padding:12px 14px;margin:14px 0;font-size:12px}.lead{color:#243b53}table{border-collapse:collapse;width:100%;margin:10px 0}th,td{border:1px solid #d9e2ec;padding:6px 8px;text-align:left;vertical-align:top}th{background:#f0f4f8}tr.ctrl.no-evidence td{color:#9aa5b1}tr.item td{background:#fafcff;font-size:12px}.sev{font-weight:600}.sev-critical{color:#b91c1c}.sev-high{color:#c2410c}.sev-medium{color:#a16207}.sev-low{color:#3f6212}.foot{margin-top:24px;color:#7b8794;font-size:11px}</style></head>
<body><h1>${esc(pack.frameworkLabel)} - validation evidence pack</h1>
<p class="sub">${esc(opts.orgName)} · scope: ${esc(pack.scopeLabel)} · generated ${esc(opts.generatedAt)}</p>
<div class="disclaimer"><strong>Mapping, not certification.</strong> ${esc(pack.disclaimer)}</div>
<h2>Validated evidence mapped to ${esc(pack.framework)} controls</h2>
${body}
<p class="foot">Every item above is a real validated exposure from the Phase 6 validated-exposure ledger (gated Layer 3 validation), referenced by finding id and proof hash. A control with no matching validated evidence is a gap, not a satisfied control.</p>
</body></html>`;
}
