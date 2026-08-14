import { PackageSearch } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import type { ToolSkillSupplyChain, ToolProvenance } from "@/lib/agents/tool-skill-supply-chain";
import type { AgentDimension, TrifectaAssessment } from "@/lib/agents/ai-agent-posture";

/*
 * X1c -- the AI-agent tool/skill supply-chain panel. THE LOAD-BEARING DISTINCTION renders visually AND
 * semantically: a tool being UNVETTED / of UNKNOWN PROVENANCE is an observable FACT (present, provenance not
 * established) -- a NEUTRAL gray statement, NOT a threat and NOT styled like a critical finding. A tool is
 * COMPROMISED / MALICIOUS only with real evidence (red, with the evidence shown) -- which the type forbids
 * without a linked finding, so it does not appear on current data. Unvetted (neutral, dashed gray) must never
 * look like compromised (solid red). The deepened trifecta preserves X1b's rendering (N-of-3; a partial never
 * renders as confirmed and never borrows confirmed severity). Introspection dimensions read honest-unavailable
 * ("would assess once connected"), never broken/0/teaser. Reuses X1a/X1b's ASI vocabulary. Moves no score.
 */

const mono = "font-mono";

// An honest-unavailable introspection dimension (amber, dashed) -- distinct from the NEUTRAL unvetted fact.
function IntrospectionRow({ label, dim }: { label: string; dim: AgentDimension }) {
  if (dim.state === "available") {
    return (
      <div className={`${mono} px-5 py-2.5`} data-tool-dim data-dim-state="available" style={{ borderTop: "1px solid var(--k-line)", display: "flex", flexWrap: "wrap", gap: 12, alignItems: "baseline" }}>
        <span style={{ fontSize: 11, color: "var(--k-sub)", flex: "1 1 240px" }}>{label}</span>
        <span style={{ fontSize: 15, color: dim.count > 0 ? "var(--k-amber)" : "var(--k-green)" }}>{dim.count}</span>
        <span style={{ fontSize: 10, color: "var(--k-faint)", flexBasis: "100%" }}>{dim.detail}</span>
      </div>
    );
  }
  return (
    <div className={`${mono} px-5 py-2.5`} data-tool-dim data-dim-state="unavailable" style={{ borderTop: "1px solid var(--k-line)", borderLeft: "3px dashed var(--k-amber)" }}>
      <div className="flex flex-wrap items-baseline gap-3">
        <span style={{ fontSize: 11, color: "var(--k-sub)", flex: "1 1 240px" }}>{label}</span>
        <span style={{ fontSize: 10.5, color: "var(--k-amber)", fontStyle: "italic" }}>not wired yet</span>
      </div>
      <div style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3, lineHeight: 1.6 }}>{dim.reason}</div>
    </div>
  );
}

// Provenance -- the UNVETTED != MALICIOUS distinction, visual + semantic. vetted (green), unvetted/unknown
// (NEUTRAL gray, dashed -- a fact, not a threat), compromised/malicious (red, only WITH evidence).
function ProvenanceRow({ p }: { p: ToolProvenance }) {
  const critical = p.state === "compromised" || p.state === "malicious";
  const tone = p.state === "vetted" ? "var(--k-green)" : critical ? "var(--k-red)" : "var(--k-faint)";
  const label =
    p.state === "vetted" ? "vetted — known-good provenance" :
    p.state === "unvetted" ? "unvetted — present, provenance not established (a fact, not a threat)" :
    p.state === "unknown-provenance" ? "unknown provenance — present but unattested (a fact, not a threat)" :
    p.state === "compromised" ? "COMPROMISED — evidenced" : "MALICIOUS — evidenced";
  return (
    <div className={`${mono} px-5 py-2.5`} data-provenance data-provenance-state={p.state} style={{ borderTop: "1px solid var(--k-line)", borderLeft: `3px ${critical ? "solid" : "dashed"} ${tone}` }}>
      <div className="flex flex-wrap items-baseline gap-3">
        <span style={{ fontSize: 11, color: "var(--k-sub)", flex: "1 1 240px" }}>Provenance of the declared tools / skills</span>
        <span data-provenance-label style={{ fontSize: 10.5, color: tone, fontStyle: critical ? "normal" : "italic" }}>{label}</span>
      </div>
      {"detail" in p ? <div style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3, lineHeight: 1.6 }}>{p.detail}</div> : null}
      {critical && "evidence" in p ? <div style={{ fontSize: 10, color: "var(--k-red)", marginTop: 3, lineHeight: 1.6 }}>{p.evidence.map((e) => `${e.detail} (finding ${e.findingId})`).join("; ")}</div> : null}
    </div>
  );
}

// The deepened trifecta -- X1b's rendering preserved: partial NEVER renders as confirmed, and never borrows
// confirmed (red) severity; a partial is amber "N of 3".
function TrifectaRow({ t }: { t: TrifectaAssessment }) {
  if (t.state === "unavailable") {
    return (
      <div className={`${mono} px-5 py-2.5`} data-trifecta data-trifecta-state="unavailable" style={{ borderTop: "1px solid var(--k-line)", borderLeft: "3px dashed var(--k-amber)" }}>
        <div className="flex flex-wrap items-baseline gap-3"><span style={{ fontSize: 11, color: "var(--k-sub)", flex: "1 1 240px" }}>Lethal trifecta</span><span style={{ fontSize: 10.5, color: "var(--k-amber)", fontStyle: "italic" }}>honest-unavailable</span></div>
        <div style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3, lineHeight: 1.6 }}>{t.reason}</div>
      </div>
    );
  }
  const confirmed = t.state === "confirmed";
  const tone = confirmed ? "var(--k-red)" : "var(--k-amber)";
  return (
    <div className={`${mono} px-5 py-2.5`} data-trifecta data-trifecta-state={t.state} style={{ borderTop: "1px solid var(--k-line)", borderLeft: `3px solid ${tone}` }}>
      <div className="flex flex-wrap items-baseline gap-3">
        <span style={{ fontSize: 11, color: "var(--k-sub)", flex: "1 1 240px" }}>Lethal trifecta</span>
        <span data-trifecta-label style={{ fontSize: 10.5, color: tone }}>{confirmed ? "CONFIRMED — all 3 components observed" : `${t.componentsObserved} of 3 observed — partial (not confirmed)`}</span>
      </div>
      <div style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3, lineHeight: 1.6 }}>{t.note}</div>
      <div style={{ marginTop: 3, display: "flex", flexDirection: "column", gap: 2 }}>
        {t.legs.map((leg) => (
          <div key={leg.component} data-trifecta-leg data-leg-state={leg.state} className={mono} style={{ fontSize: 9.5, color: leg.state === "observed" ? "var(--k-sub)" : "var(--k-faint)", lineHeight: 1.5, paddingLeft: 10, borderLeft: "2px solid var(--k-line)" }}>
            {leg.component}: <span style={{ color: leg.state === "observed" ? "var(--k-amber)" : "var(--k-faint)" }}>{leg.state}</span> — {leg.basis}
          </div>
        ))}
      </div>
    </div>
  );
}

export function ToolSkillSupplyChainPanel({ tsc }: { tsc: ToolSkillSupplyChain }) {
  const declared = tsc.declaredToolsAndSkills;
  return (
    <Panel
      icon={PackageSearch}
      title={`AI tool/skill supply chain${tsc.scope === "client" ? ` · ${tsc.scopeLabel}` : ""}`}
      right={<span className={mono} style={{ fontSize: 11, color: "var(--k-faint)" }}>{declared.state === "available" ? `${declared.count} declared` : "honest-unavailable"}</span>}
    >
      <div className={`${mono} px-5 py-3`} data-tool-skill data-scope={tsc.scope} style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.7 }}>
        What tools and skills the agent can invoke, and their provenance. A tool being <span style={{ color: "var(--k-faint)" }}>unvetted / unknown-provenance</span> is an observable FACT (present, provenance not established) — <span style={{ color: "var(--k-text)" }}>not a threat</span>, and not styled like a critical finding. A tool reads <span style={{ color: "var(--k-red)" }}>compromised / malicious</span> only with real evidence. Whether a tool is compromised or over-permissioned needs live agent introspection (honest-unavailable). It moves no posture score.
      </div>

      {/* Grounded: the declared tools/skills the agent can invoke (a neutral count). */}
      <IntrospectionRow label="Declared tools / skills the agent can invoke (AI-BOM ML-BOM + shadow-AI)" dim={declared} />

      {/* Provenance -- unvetted (neutral fact) vs compromised (evidenced, red). */}
      <ProvenanceRow p={tsc.provenance} />

      {/* The deepened lethal trifecta (X1b's guard preserved). */}
      <TrifectaRow t={tsc.trifecta} />
      <div className={`${mono} px-5 py-2`} style={{ fontSize: 9.5, color: "var(--k-faint)", lineHeight: 1.6 }}>{tsc.trifectaNote}</div>

      {/* Honest-unavailable introspection dimensions (amber, dashed -- distinct from the neutral unvetted fact). */}
      <IntrospectionRow label="Per-tool provenance (vetted vs unvetted)" dim={tsc.perToolProvenance} />
      <IntrospectionRow label="Compromise / over-permission detection" dim={tsc.compromiseDetection} />
      <IntrospectionRow label="Per-tool permissions (a compromised tool's blast radius)" dim={tsc.toolPermissions} />

      {/* ASI vocabulary reuse (ASI08 supply chain + ASI02 tool misuse). */}
      <div className={`${mono} px-5 py-2`} style={{ borderTop: "1px solid var(--k-line)", display: "flex", flexWrap: "wrap", gap: 12 }} data-tool-asi>
        {tsc.asiTags.map((t) => (
          <span key={t.id} style={{ fontSize: 10, color: t.state === "grounded" ? "var(--k-amber)" : "var(--k-faint)" }}>{t.id}: {t.state}</span>
        ))}
      </div>
      <div className={`${mono} px-5 py-2`} style={{ fontSize: 9.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }} data-tool-seam>{tsc.aiIdentitySeam}</div>
    </Panel>
  );
}
