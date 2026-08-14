import { ScanSearch, ShieldAlert, FileCode2, Radar } from "lucide-react";

import { requireOperator } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { detectionEngineeringForScope, type DetectionEngineeringView, type AuthoredDetection, type DetectionStatus } from "@/lib/agents/detection-engineering";
import { Panel } from "@/components/instrument/instrument";

/*
 * Detection-engineering loop (Phase 4.3) -- surfaced. An AUTHORED detection (a concrete rule/signature/query)
 * that would catch a validated attack in future, composing the 4.1 fleet CLASS patterns + the purple-team
 * ATT&CK catalog. INERT: every detection is a PROPOSAL that deploys to nothing (deployed:false is visible on
 * each). GROUNDED coverage: a detection shows exactly the class/technique it covers and its honest status --
 * authored (proposal) / gap-open (a real emulation found the technique undetected) / proven-to-catch (a real
 * gated re-validation observed it detected) -- NEVER a fabricated "you're now protected". Where it composes a
 * 4.1 fleet pattern, the detection is authored from the ABSTRACT class only, so it is ownerless and no source
 * client is derivable (the UI names no client). Estate = fleet + purple-team coverage; client = its own
 * fleet-derived authored detections. Honest-empty where there is no validated pattern to build from. No score.
 */
export const dynamic = "force-dynamic";

// The honest coverage status of a detection, weakest to strongest evidence. proven-to-catch is green ONLY
// with a real detected re-validation; authored/gap-open are proposals, never "protected".
function StatusBadge({ d }: { d: AuthoredDetection }) {
  const map: Record<DetectionStatus, { text: string; color: string; border: string; title: string }> = {
    "proven-to-catch": { text: "PROVEN TO CATCH", color: "var(--k-green)", border: "1px solid var(--k-line)", title: "a real gated re-validation observed this technique now DETECTED (proven evidence)" },
    "gap-open": { text: "GAP OPEN", color: "var(--k-amber)", border: "1px solid var(--k-amber)", title: "the technique was emulated and a real telemetry check found it NOT detected — an open gap this authored rule is proposed to close" },
    authored: { text: "AUTHORED", color: "var(--k-sub)", border: "1px solid var(--k-line)", title: "a rule was authored (a proposal); not yet proven to catch" },
  };
  const s = map[d.status];
  return <span className="font-mono" title={s.title} style={{ fontSize: 9.5, color: s.color, border: s.border, padding: "1px 6px", borderRadius: 3, whiteSpace: "nowrap" }}>{s.text}</span>;
}

// deployed:false is visible on EVERY detection: authoring produces a proposal and deploys nothing.
function NotDeployedChip() {
  return <span className="font-mono" title="authored, not deployed — a proposal only; Korrith pushes it to no SIEM/EDR and runs nothing. Any future deploy would be a separate, operate-gated action." style={{ fontSize: 9.5, color: "var(--k-faint)", border: "1px dashed var(--k-line)", padding: "1px 6px", borderRadius: 3, whiteSpace: "nowrap" }}>not deployed</span>;
}

function DetectionRow({ d, first }: { d: AuthoredDetection; first: boolean }) {
  return (
    <div data-detection data-status={d.status} data-deployed={String(d.deployed)} style={{ borderTop: first ? "none" : "1px solid var(--k-line)", padding: "12px 20px" }}>
      <div className="flex flex-wrap items-center gap-3">
        <ShieldAlert size={13} color={d.status === "proven-to-catch" ? "var(--k-green)" : d.status === "gap-open" ? "var(--k-amber)" : "var(--k-faint)"} />
        <span className="font-mono" style={{ fontSize: 12, color: "var(--k-text)", flex: "1 1 260px", minWidth: 0 }}>{d.title}</span>
        <span className="font-mono" style={{ fontSize: 10, color: "var(--k-sub)", border: "1px solid var(--k-line)", padding: "1px 6px", borderRadius: 3 }}>{d.kind}</span>
        {d.mitre ? <span className="font-mono" style={{ fontSize: 10, color: "var(--k-cyan)" }}>{d.mitre}</span> : null}
        <StatusBadge d={d} />
        <NotDeployedChip />
      </div>
      <div className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", marginTop: 6, lineHeight: 1.6 }}>
        Covers: {d.coverage}
      </div>
      <div className="font-mono" style={{ fontSize: 9.5, color: "var(--k-faint)", marginTop: 3 }}>
        logsource: {d.logsource} · grounded from: {d.groundedFrom} · provenance: {d.provenance}
      </div>
      <details style={{ marginTop: 6 }}>
        <summary className="font-mono" style={{ fontSize: 9.5, color: "var(--k-sub)", cursor: "pointer" }}><FileCode2 size={11} style={{ display: "inline", verticalAlign: "-1px" }} /> authored rule (portable, not deployed)</summary>
        <pre className="font-mono" style={{ fontSize: 9.5, color: "var(--k-sub)", background: "var(--k-panel-2, rgba(255,255,255,0.02))", border: "1px solid var(--k-line)", borderRadius: 4, padding: "8px 10px", marginTop: 4, whiteSpace: "pre-wrap", overflowX: "auto" }}>{d.ruleText}</pre>
      </details>
    </div>
  );
}

function CoverageStrip({ v }: { v: DetectionEngineeringView }) {
  return (
    <div className="px-5 py-3 font-mono" data-detection-coverage style={{ fontSize: 11, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", display: "flex", flexWrap: "wrap", gap: 16 }}>
      <span><span style={{ color: "var(--k-sub)", fontSize: 15 }}>{v.coverage.authored}</span> authored</span>
      <span><span style={{ color: "var(--k-amber)", fontSize: 15 }}>{v.coverage.gapOpen}</span> gap-open</span>
      <span><span style={{ color: "var(--k-green)", fontSize: 15 }}>{v.coverage.provenToCatch}</span> proven-to-catch</span>
    </div>
  );
}

const introText =
  "Every validated attack pattern becomes an AUTHORED detection — a concrete, portable rule that would catch it next time. These are proposals: Korrith deploys them to nothing (deployed:false, shown on each) and runs nothing. A rule reads authored until a real gated re-validation observes the technique detected; only then is it proven-to-catch. Never a fabricated “you’re now protected”. This moves no posture score.";

function EstateView({ v }: { v: DetectionEngineeringView }) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-detections data-scope="estate">
      <Panel icon={ScanSearch} title="Detection engineering — fleet & purple-team coverage" right={<span className="font-mono" style={{ fontSize: 11, color: v.detections.length ? "var(--k-sub)" : "var(--k-faint)" }}>{v.detections.length} authored · all not-deployed</span>}>
        <div className="px-5 py-4" style={{ fontSize: 12.5, color: "var(--k-sub)", lineHeight: 1.7 }}>{introText}</div>
        <div className="px-5 py-2 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>
          Fleet detections are authored from the ABSTRACT class pattern only (an impersonation technique, a breach source type) — ownerless, with no source client derivable. Purple-team detections carry their real, already-recorded telemetry outcome.
        </div>
        <CoverageStrip v={v} />
      </Panel>

      <Panel icon={Radar} title="Authored detections">
        {v.empty ? (
          <div className="px-5 py-8 font-mono" data-detections-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>No validated pattern to build a detection from yet. Honest-empty — no fabricated coverage.</div>
        ) : (
          v.detections.map((d, i) => <DetectionRow key={d.key} d={d} first={i === 0} />)
        )}
      </Panel>
    </div>
  );
}

function ClientView({ v }: { v: DetectionEngineeringView }) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-detections data-scope="client">
      <Panel icon={ScanSearch} title="Your fleet-derived detections" right={<span className="font-mono" style={{ fontSize: 11, color: v.detections.length ? "var(--k-sub)" : "var(--k-faint)" }}>{v.detections.length} authored · all not-deployed</span>}>
        <div className="px-5 py-4" style={{ fontSize: 12.5, color: "var(--k-sub)", lineHeight: 1.7 }}>{introText}</div>
        <div className="px-5 py-2 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>
          The detections are authored from the abstract class patterns your own exposures match — the rule itself is ownerless and names no other client. You see the class and the rule only.
        </div>
        <CoverageStrip v={v} />
      </Panel>

      <Panel icon={Radar} title="Authored detections">
        {v.empty ? (
          <div className="px-5 py-8 font-mono" data-detections-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>No fleet pattern your exposures match yet — nothing to author a detection from. Honest-empty, no fabricated protection.</div>
        ) : (
          v.detections.map((d, i) => <DetectionRow key={d.key} d={d} first={i === 0} />)
        )}
      </Panel>
    </div>
  );
}

export default async function DetectionsPage() {
  const t = await requireOperator();
  const scope = await getActiveScope(t);
  const v = await detectionEngineeringForScope(t.orgId, scope);
  return scope.kind === "estate" ? <EstateView v={v} /> : <ClientView v={v} />;
}
