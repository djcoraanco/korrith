import { Bot, Plug } from "lucide-react";

import { requireTenant } from "@/lib/tenant";
import { listInternalAgents, externalAgentsForScope } from "@/lib/agents/control";
import { getActiveScope } from "@/lib/profile";
import { schedulerStatus } from "@/lib/scheduler";
import { Panel } from "@/components/instrument/instrument";
import { InternalAgentRow } from "@/components/agents/internal-agent-row";
import { ExternalAgentCard } from "@/components/agents/external-agent-card";
import { BuildAgent } from "@/components/agents/build-agent";

/*
 * Agents control center. The internal list is the real spine registry plus any
 * custom agents on the spine, with persisted enable state, real last-run times
 * from the audit log and cadence-derived next runs. The external list is a
 * roadmap catalog rendered at its true state. Build an agent persists a real
 * definition with a harmless heartbeat executor. Nothing here is placeholder.
 */
export default async function AgentsPage() {
  const t = await requireTenant();
  const scope = await getActiveScope(t.orgId);
  const internal = await listInternalAgents(t.orgId);
  // External catalog at its true, scope-aware state: vuln-scan reads "live" only
  // for the estate once it has actually run; a client never sees it as live.
  const external = await externalAgentsForScope(t.orgId, scope);

  const enabledCount = internal.filter((a) => a.enabled).length;
  const customCount = internal.filter((a) => a.kind === "custom").length;

  // Honest scheduler indicator, read from the database heartbeat the tick writes
  // (truthful across the standalone module boundary): "active" only when a tick
  // ran recently; otherwise "not running", so an enabled-but-overdue agent is
  // never misread as scheduled and the cron route is pointed to as the backup.
  const sched = await schedulerStatus(t.orgId);
  const schedulerActive = sched.running;
  const schedulerText = schedulerActive
    ? "scheduler active"
    : "scheduler not running · runs via the cron route until enabled in-process";
  const schedulerColor = schedulerActive ? "var(--k-green)" : "var(--k-faint)";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <Panel
        icon={Bot}
        title="Internal agents"
        right={
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
            {enabledCount} of {internal.length} enabled
            {customCount > 0 ? ` · ${customCount} custom` : ""}
          </span>
        }
      >
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, padding: "12px 16px" }}>
          <div style={{ display: "flex", flexDirection: "column", gap: 4, minWidth: 0 }}>
            <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>
              Agents bound to the spine. Toggle scheduled runs or run one now.
            </span>
            <span
              className="font-mono"
              data-scheduler-status={schedulerActive ? "active" : "inactive"}
              style={{ fontSize: 10, color: schedulerColor, display: "flex", alignItems: "center", gap: 6 }}
            >
              <span style={{ width: 6, height: 6, borderRadius: 9, background: schedulerColor }} />
              {schedulerText}
            </span>
          </div>
          <BuildAgent />
        </div>

        {internal.map((agent) => (
          <InternalAgentRow key={agent.agentId} agent={agent} />
        ))}
      </Panel>

      <Panel
        icon={Plug}
        title="External agents"
        right={
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
            roadmap catalog
          </span>
        }
      >
        <div style={{ padding: "12px 16px" }}>
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>
            Connectable capability agents. Each shows its true state. Capabilities that read your own
            infrastructure are live on the estate and roadmap for a client until the host agent is
            installed there.
          </span>
        </div>
        <div
          className="grid"
          style={{ gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))", gap: 12, padding: "0 16px 16px" }}
        >
          {external.map((agent) => (
            <ExternalAgentCard key={agent.id} agent={agent} />
          ))}
        </div>
      </Panel>
    </div>
  );
}
