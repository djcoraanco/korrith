import { ClipboardCheck } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import type { AuditEvidence, ControlEvidence } from "@/lib/agents/audit-evidence";

/*
 * X3 -- CONTINUOUS AUDIT-EVIDENCE, an auditor-facing panel. It maps each VALIDATED finding to the control it
 * EVIDENCES across frameworks. THE LIABILITY LINE IS UNMISTAKABLE: Korrith provides EVIDENCE TOWARD controls;
 * it does NOT certify compliance or declare a control met. There is deliberately no percentage, no grade, and
 * no audit-conclusion wording -- coverage is shown as COUNTS only.
 * The four states render visually + semantically DISTINCT:
 *   - evidenced (green): a validated finding evidences it -- the LINKED finding is shown (checkable/auditable);
 *   - partial (amber): some evidence, and what is still missing;
 *   - not-evidenced (faint amber): in Korrith's technical scope, no validated finding yet -- a real gap;
 *   - out-of-scope (faint/dashed): a policy/process control Korrith does NOT assess -- a boundary statement,
 *     NOT a technical failure. It must never read as a gap.
 * Honest-sparse is correct: most controls read partial / not-evidenced / out-of-scope. Moves no posture score.
 */

const mono = "font-mono";

const STATE_TONE: Record<ControlEvidence["state"], string> = {
  evidenced: "var(--k-green)",
  partial: "var(--k-amber)",
  "not-evidenced": "var(--k-amber)",
  "out-of-scope": "var(--k-faint)",
};
const STATE_LABEL: Record<ControlEvidence["state"], string> = {
  evidenced: "evidenced",
  partial: "partial",
  "not-evidenced": "not evidenced — a gap",
  "out-of-scope": "out of scope — not assessed",
};

// One control row. evidenced/partial ALWAYS show their linked validated finding(s) (findingId + proof hash),
// so the evidence is checkable. not-evidenced and out-of-scope render DISTINCTLY (a gap vs a boundary).
function ControlRow({ c }: { c: ControlEvidence }) {
  const tone = STATE_TONE[c.state];
  const dashed = c.state === "not-evidenced" || c.state === "out-of-scope";
  return (
    <div className={`${mono} px-5 py-2.5`} data-control-evidence data-control-id={c.controlId} data-control-state={c.state} style={{ borderTop: "1px solid var(--k-line)", borderLeft: `3px ${dashed ? "dashed" : "solid"} ${tone}` }}>
      <div className="flex flex-wrap items-baseline gap-3">
        <span style={{ fontSize: 10.5, color: "var(--k-faint)", minWidth: 96 }}>{c.controlId}</span>
        <span style={{ fontSize: 11, color: c.state === "out-of-scope" ? "var(--k-faint)" : "var(--k-sub)", flex: "1 1 240px" }}>{c.title}</span>
        <span data-control-state-label style={{ fontSize: 10.5, color: tone, fontStyle: dashed ? "italic" : "normal" }}>{STATE_LABEL[c.state]}</span>
      </div>
      {c.state === "evidenced" || c.state === "partial" ? (
        <div style={{ marginTop: 3, display: "flex", flexDirection: "column", gap: 2 }}>
          {c.state === "partial" ? <div style={{ fontSize: 9.5, color: "var(--k-amber)", lineHeight: 1.5 }}>{c.uncovered}</div> : null}
          {c.evidence.map((e, i) => (
            <div key={i} data-control-evidence-ref className={mono} style={{ fontSize: 9.5, color: "var(--k-faint)", lineHeight: 1.5, paddingLeft: 10, borderLeft: "2px solid var(--k-line)" }}>
              <span style={{ color: "var(--k-cyan)" }}>{e.phaseLabel}</span> — {e.proven} · <span style={{ color: "var(--k-sub)" }}>finding {e.findingId.slice(0, 10)}</span> · proof {e.proofHash}
            </div>
          ))}
        </div>
      ) : (
        <div style={{ fontSize: 9.5, color: "var(--k-faint)", marginTop: 3, lineHeight: 1.6 }}>{c.reason}</div>
      )}
    </div>
  );
}

export function AuditEvidencePanel({ audit }: { audit: AuditEvidence }) {
  return (
    <Panel
      icon={ClipboardCheck}
      title={`Continuous audit-evidence${audit.scope === "client" ? ` · ${audit.scopeLabel}` : ""}`}
      right={<span className={mono} style={{ fontSize: 11, color: "var(--k-faint)" }}>evidence toward controls — not an audit conclusion</span>}
    >
      <div className={`${mono} px-5 py-3`} style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.7 }} data-audit-evidence data-scope={audit.scope}>
        Each control is mapped to the VALIDATED findings that <span style={{ color: "var(--k-text)" }}>evidence</span> it. Korrith provides <span style={{ color: "var(--k-text)" }}>evidence toward</span> controls — it does not certify or conclude compliance, and it does not declare a control met (those are audit conclusions). States:
        <span style={{ color: "var(--k-green)" }}> evidenced</span> (a validated finding backs it — the linked finding is shown) ·
        <span style={{ color: "var(--k-amber)" }}> partial</span> (some evidence, and what is missing) ·
        <span style={{ color: "var(--k-amber)" }}> not evidenced</span> (in scope, no validated finding yet — a real gap) ·
        <span style={{ color: "var(--k-faint)" }}> out of scope</span> (a policy/process control Korrith does not technically assess — a boundary, not a failure). Coverage is shown as counts, never a grade. It moves no posture score.
      </div>

      {audit.frameworks.map((f) => (
        <div key={f.framework} data-audit-framework={f.framework}>
          <div className={`${mono} px-5 py-2`} style={{ borderTop: "1px solid var(--k-line)", display: "flex", flexWrap: "wrap", gap: 12, alignItems: "baseline", background: "var(--k-panel-2, rgba(255,255,255,0.02))" }}>
            <span style={{ fontSize: 12, color: "var(--k-text)", flex: "1 1 160px" }}>{f.framework}</span>
            <span data-audit-counts className={mono} style={{ fontSize: 10, color: "var(--k-faint)" }}>
              <span style={{ color: "var(--k-green)" }}>{f.summary.evidenced} evidenced</span> · <span style={{ color: "var(--k-amber)" }}>{f.summary.partial} partial</span> · {f.summary.notEvidenced} not-evidenced · {f.summary.outOfScope} out-of-scope
            </span>
          </div>
          {f.controls.map((c) => <ControlRow key={c.controlId} c={c} />)}
        </div>
      ))}

      {/* Exportable evidence bundle for GRC ingestion (Korrith is the evidence layer, not a GRC platform). */}
      <div className={`${mono} px-5 py-2`} style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }} data-grc-bundle>
        Export the per-control evidence bundle (state + linked validated-finding proof references) for your GRC platform:{" "}
        <a href="/cybersecurity/report/audit-evidence?format=json" target="_blank" rel="noreferrer" style={{ color: "var(--k-cyan)" }}>audit-evidence.json</a>. Korrith feeds your GRC platform; it is not one.
      </div>

      <div className={`${mono} px-5 py-2`} style={{ fontSize: 9.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }} data-audit-note>
        {audit.note}
      </div>
    </Panel>
  );
}
