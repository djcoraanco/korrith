import { Bot } from "lucide-react";

import { relativeTime, formatDateTime } from "@/lib/utils";
import type { InternalAgentView } from "@/lib/agents/control";
import { toggleAgentAction } from "@/app/(dashboard)/agents/actions";
import { FormSubmit } from "@/components/agents/form-submit";
import { RunAgentButton } from "@/components/agents/run-agent-button";
import { DeleteAgentButton } from "@/components/agents/delete-agent-button";

/*
 * One internal agent on the spine. Every value here is real: name, what it
 * watches and cadence come from the registry or the agent definition; status is
 * derived from the persisted enabled flag and the real last-run time; last run
 * comes from the audit log; next run is derived from cadence. Where there is no
 * value yet it reads an explicit honest state, never a fabricated number.
 */

function humanizeCadence(minutes: number): string {
  if (minutes < 60) return `every ${minutes}m`;
  if (minutes < 1440) return `every ${Math.round(minutes / 60)}h`;
  return `every ${Math.round(minutes / 1440)}d`;
}

const statusColor: Record<InternalAgentView["status"], string> = {
  scheduled: "var(--k-green)",
  idle: "var(--k-sub)",
  paused: "var(--k-faint)",
};

const statusLabel: Record<InternalAgentView["status"], string> = {
  scheduled: "scheduled",
  idle: "awaiting first run",
  paused: "paused",
};

export function InternalAgentRow({ agent }: { agent: InternalAgentView }) {
  // Agents use blue; cyan stays reserved for Argus cognition (argus-core).
  const accent = agent.isArgus ? "var(--k-cyan)" : "var(--k-blue)";
  const sColor = statusColor[agent.status];

  const lastRunText = agent.lastRunAt ? relativeTime(agent.lastRunAt) : "no runs yet";
  // Honest next-run: paused when disabled, "after first run" before any run, the
  // real scheduled time when it is in the future, and an explicit overdue state
  // (not a stale past timestamp) when the agent is enabled, past due, and the
  // runner has not yet executed it.
  const overdue = agent.nextRunAt != null && agent.nextRunAt.getTime() <= Date.now();
  const nextRunText =
    agent.status === "paused"
      ? "paused"
      : agent.nextRunAt == null
        ? "after first run"
        : overdue
          ? "due now · awaiting runner"
          : formatDateTime(agent.nextRunAt);

  // A scaffold has no capability logic yet: its scheduled run only emits a
  // heartbeat. So its run line reads as a heartbeat, never as a completed scan
  // (no "last run"/"next run" that would imply a finished capability run). The
  // heartbeat timestamp still shows, to prove the scheduler reaches it.
  const heartbeatText = agent.lastRunAt
    ? `last heartbeat ${relativeTime(agent.lastRunAt)}`
    : agent.status === "paused"
      ? "paused"
      : "awaiting first heartbeat";
  const badgeLabel = agent.isScaffold ? "scaffold" : agent.kind;

  return (
    <div
      style={{
        display: "flex",
        flexWrap: "wrap",
        alignItems: "center",
        gap: 12,
        padding: "13px 16px",
        borderTop: "1px solid var(--k-line)",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 10, flex: "2 1 240px", minWidth: 0 }}>
        <Bot size={17} color={accent} style={{ flexShrink: 0 }} />
        <div style={{ minWidth: 0 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span className="font-mono" style={{ fontSize: 13, color: "var(--k-text)" }}>
              {agent.name}
            </span>
            <span
              className="font-mono"
              style={{
                fontSize: 9,
                letterSpacing: "0.08em",
                color: agent.isScaffold ? "var(--k-amber)" : "var(--k-faint)",
                border: `1px solid ${agent.isScaffold ? "var(--k-amber)" : "var(--k-line)"}`,
                padding: "0 5px",
              }}
            >
              {badgeLabel}
            </span>
          </div>
          <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", marginTop: 3 }}>
            watches {agent.watches}
          </div>
        </div>
      </div>

      <div style={{ flex: "1 1 150px", minWidth: 0 }}>
        <div className="font-mono" style={{ fontSize: 11, display: "flex", alignItems: "center", gap: 6, color: sColor }}>
          <span style={{ width: 6, height: 6, borderRadius: 9, background: sColor }} />
          {statusLabel[agent.status]}
        </div>
        <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3 }}>
          {humanizeCadence(agent.cadenceMinutes)}
        </div>
      </div>

      <div className="font-mono" style={{ flex: "1 1 150px", fontSize: 10, color: "var(--k-faint)" }}>
        {agent.isScaffold ? (
          <>
            <div>no logic yet · heartbeat only</div>
            <div style={{ marginTop: 3, color: "var(--k-sub)" }}>{heartbeatText}</div>
          </>
        ) : (
          <>
            <div>
              last run <span style={{ color: "var(--k-sub)" }}>{lastRunText}</span>
            </div>
            <div style={{ marginTop: 3 }}>
              next run <span style={{ color: "var(--k-sub)" }}>{nextRunText}</span>
            </div>
          </>
        )}
      </div>

      <div style={{ display: "flex", alignItems: "center", gap: 8, flex: "0 0 auto" }}>
        <RunAgentButton agentId={agent.agentId} accent={accent} />
        <form action={toggleAgentAction}>
          <input type="hidden" name="agentId" value={agent.agentId} />
          <input type="hidden" name="enabled" value={agent.enabled ? "false" : "true"} />
          <FormSubmit
            pendingLabel="saving"
            style={{
              display: "flex",
              alignItems: "center",
              gap: 5,
              background: "transparent",
              color: agent.enabled ? "var(--k-sub)" : accent,
              border: "1px solid var(--k-line)",
              padding: "4px 9px",
              fontSize: 11,
            }}
            title={agent.enabled ? "Disable scheduled runs" : "Enable scheduled runs"}
          >
            {agent.enabled ? "disable" : "enable"}
          </FormSubmit>
        </form>
        {/* Custom (scaffold) agents are deletable by the operator; builtins are
            core capability agents and show no delete control. The server action
            refuses a delete that targets a builtin regardless of the UI. */}
        {agent.isScaffold ? <DeleteAgentButton agentId={agent.agentId} agentName={agent.name} /> : null}
      </div>
    </div>
  );
}
