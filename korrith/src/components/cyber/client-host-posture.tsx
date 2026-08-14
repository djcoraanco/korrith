import { Server, ShieldCheck, Users, Bug, Flame, ListChecks, type LucideIcon } from "lucide-react";

import { Panel, Cell, toneColor } from "@/components/instrument/instrument";
import { relativeTime } from "@/lib/utils";
import type { HostAgentPostureRow, HostAgentPostureState } from "@/lib/agents/host-agent";

/*
 * Client host-posture panel: the agent-fed mirror of the estate's "host posture (live)" panel,
 * scoped to one client and fed by its host agent's signed evidence. One cell per reader
 * capability the agent reports (os-patch, config-posture, identity-access including
 * file-integrity, host-malware, crowdsec), reading the honest-states flip in place: roadmap
 * where no agent is enrolled, live on fresh signed evidence whose reading is real, and
 * unavailable when the agent goes silent or a present-only tool is absent, never a clean bill.
 *
 * Client-boundary safe: it only ever shows this client's own agent and host data. PII-free:
 * the summaries are counts and roles only, never a name, email or file content (the agent
 * enforces this; this panel surfaces nothing more).
 */

const ICONS: Record<string, LucideIcon> = {
  "os-patch": ListChecks,
  "config-posture": ShieldCheck,
  "identity-access": Users,
  "host-malware": Bug,
  "crowdsec": Flame,
};

const TONE: Record<HostAgentPostureState, string> = { live: "green", unavailable: "amber", roadmap: "faint" };
const STATUS_WORD: Record<HostAgentPostureState, string> = { live: "live", unavailable: "unavailable", roadmap: "roadmap" };

export function ClientHostPosturePanel({ rows }: { rows: HostAgentPostureRow[] }) {
  const liveCount = rows.filter((r) => r.state === "live").length;
  const anyAgent = rows.some((r) => r.state !== "roadmap");
  return (
    <Panel
      icon={Server}
      title="Layer 2 · host posture (via agent)"
      right={<span className="font-mono" style={{ fontSize: 11, color: liveCount ? "var(--k-green)" : "var(--k-faint)" }}>{liveCount}/{rows.length} live</span>}
    >
      <div className="px-5 py-2 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.5 }}>
        read-only via a Korrith agent on this client&apos;s host. roadmap until enrolled, live only on fresh signed evidence inside the freshness window, unavailable (never clean) if the agent goes silent or a present-only tool is absent. counts and roles only, never a name, email or file content.
      </div>
      <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))" }}>
        {rows.map((r, i) => {
          const sc = toneColor(TONE[r.state]);
          const at = r.lastEvidenceAt ? `${r.fresh ? "fresh" : "last"} ${relativeTime(r.lastEvidenceAt)}` : r.state === "roadmap" ? "no agent enrolled" : "awaiting first report";
          const where = r.host ? `${r.host} · ${at}` : at;
          const statusLabel = r.state === "live" ? `live · ${r.reading}` : STATUS_WORD[r.state];
          return (
            <Cell
              key={r.capability}
              borderLeft={i % 3 !== 0}
              icon={ICONS[r.capability] ?? Server}
              label={r.name}
              status={statusLabel}
              sc={sc}
              l1={r.summary}
              l2={`${r.kind} reader · ${where}`}
            />
          );
        })}
      </div>
      {!anyAgent ? (
        <div className="px-5 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          No host agent is enrolled for this client yet, so each capability reads roadmap (not yet). Install a read-only Korrith agent on the client host and authorize it from the Host Agents page; each capability flips live on its first fresh signed report.
        </div>
      ) : null}
    </Panel>
  );
}
