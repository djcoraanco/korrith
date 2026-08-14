import { BrainCircuit } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import type { AiBomStateInfo } from "@/lib/agents/ai-bom";
import { EU_AI_ACT_CONTEXT } from "@/lib/agents/ai-bom";

/*
 * AI exposure / AI-BOM (ai-bom), a host-internal Layer 2 panel. The estate sees its own
 * AI surface (exposed provider keys redacted, exposed model/inference endpoints,
 * over-privileged AI accounts) and its AI bill of materials (CycloneDX ML-BOM). A client
 * is host-gated (roadmap). Honest states; secrets are redacted, never displayed.
 */

const mono = "font-mono";

export function AiBomPanel({ state, roadmap }: { state?: AiBomStateInfo | null; roadmap?: boolean }) {
  if (roadmap) {
    return (
      <Panel icon={BrainCircuit} title="AI exposure / AI-BOM">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          AI surface detection (exposed provider keys, model/inference endpoints, over-privileged AI accounts) and the AI bill of materials are host-internal, so they need the installable client-host agent, which is on the roadmap. once that host connects, this lights up live for this client automatically.
        </div>
      </Panel>
    );
  }
  if (!state) {
    return (
      <Panel icon={BrainCircuit} title="AI exposure / AI-BOM">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          ready on the estate. the next sweep detects the AI surface (provider keys redacted on detection, model/inference endpoints, over-privileged AI accounts) and inventories the AI components into a CycloneDX ML-BOM alongside the SBOM.
        </div>
      </Panel>
    );
  }
  if (state.status === "unavailable") {
    return (
      <Panel icon={BrainCircuit} title="AI exposure / AI-BOM" right={<span className={mono} style={{ fontSize: 10, color: "var(--k-amber)" }}>unavailable</span>}>
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-amber)", lineHeight: 1.6 }}>the AI surface could not be read this sweep, so no AI posture is asserted (no clean bill implied).</div>
      </Panel>
    );
  }
  if (state.status === "not-applicable") {
    return (
      <Panel icon={BrainCircuit} title="AI exposure / AI-BOM" right={<span className={mono} style={{ fontSize: 10, color: "var(--k-green)" }}>no AI surface</span>}>
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          no AI surface detected on the estate, so this is not applicable. {EU_AI_ACT_CONTEXT}
        </div>
      </Panel>
    );
  }
  const exposures = state.keyCount + state.endpointCount + state.overPrivilegedCount;
  return (
    <Panel icon={BrainCircuit} title="AI exposure / AI-BOM" right={<span className={mono} style={{ fontSize: 10, color: exposures > 0 ? "var(--k-amber)" : "var(--k-green)" }}>{exposures} exposure{exposures === 1 ? "" : "s"}</span>}>
      <div className={`${mono} px-5 py-3`} style={{ fontSize: 11, color: "var(--k-sub)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
        AI-BOM: {state.componentCount} AI component{state.componentCount === 1 ? "" : "s"} inventoried (CycloneDX ML-BOM). {exposures > 0 ? `${state.keyCount} exposed provider key(s) (redacted), ${state.endpointCount} exposed endpoint(s), ${state.overPrivilegedCount} over-privileged AI account(s); each is a finding with redacted evidence.` : "no AI exposure found (a real all-clear from a scan that read the AI surface)."}
      </div>
      <div className={`${mono} px-5 py-3`} style={{ fontSize: 10, color: "var(--k-faint)", lineHeight: 1.6 }}>{EU_AI_ACT_CONTEXT} Exposed key values are read only to derive a redacted reference and are never stored or displayed.</div>
    </Panel>
  );
}
