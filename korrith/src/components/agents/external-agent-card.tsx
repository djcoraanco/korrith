import { Plug } from "lucide-react";

import type { ExternalAgent } from "@/lib/agents/control";

/*
 * One external capability agent from the roadmap catalog. It renders its true
 * state and nothing more: none are built yet, so each is coming soon with a
 * disabled affordance. We never present an unbuilt capability as running or as
 * available to enable. When a capability ships, its state changes in the catalog
 * and the affordance follows.
 */

const stateLabel: Record<ExternalAgent["state"], string> = {
  enabled: "connected",
  available: "ready",
  "coming-soon": "coming soon",
  live: "live",
  unavailable: "scan unavailable",
  "not-applicable": "not applicable",
  incomplete: "did not complete",
};

const stateColor: Record<ExternalAgent["state"], string> = {
  enabled: "var(--k-green)",
  available: "var(--k-blue)",
  "coming-soon": "var(--k-faint)",
  live: "var(--k-green)",
  unavailable: "var(--k-amber)",
  "not-applicable": "var(--k-faint)",
  incomplete: "var(--k-amber)",
};

export function ExternalAgentCard({ agent }: { agent: ExternalAgent }) {
  const color = stateColor[agent.state];
  const comingSoon = agent.state === "coming-soon";
  const live = agent.state === "live";
  const unavailable = agent.state === "unavailable";
  const available = agent.state === "available";
  // The capability agents that are built (vuln-scan, secret-scan) run as part of
  // the estate sweep; they have NO enable control. Every state except coming-soon
  // renders a non-interactive status chip, never a call-to-action button: "ready"
  // before the first sweep, then live / clean / scan-unavailable from the last run.
  // Coming soon stays an honestly disabled affordance.
  const chipText = live
    ? "live on estate"
    : unavailable
      ? "scan unavailable"
      : agent.state === "enabled"
        ? "connected"
        : available
          ? "runs on next sweep"
          : "coming soon";

  return (
    <div
      data-external-agent={agent.id}
      data-agent-state={agent.state}
      style={{ border: "1px solid var(--k-line)", padding: 14, display: "flex", flexDirection: "column", gap: 9 }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 9 }}>
        <Plug size={15} color="var(--k-blue)" style={{ flexShrink: 0 }} />
        <span className="font-mono" style={{ fontSize: 13, color: "var(--k-text)", flex: 1, minWidth: 0 }}>
          {agent.name}
        </span>
        <span className="font-mono" style={{ fontSize: 10, display: "flex", alignItems: "center", gap: 5, color }}>
          <span style={{ width: 6, height: 6, borderRadius: 9, background: color }} />
          {stateLabel[agent.state]}
        </span>
      </div>

      <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", lineHeight: 1.45 }}>
        watches {agent.watches}
        {agent.via ? (
          <span style={{ color: "var(--k-faint)" }}> · via {agent.via}</span>
        ) : null}
      </div>

      {agent.note ? (
        <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", lineHeight: 1.4 }}>
          {agent.note}
        </div>
      ) : null}

      {comingSoon ? (
        <button
          type="button"
          disabled
          className="font-mono"
          style={{
            alignSelf: "flex-start",
            background: "transparent",
            color: "var(--k-faint)",
            border: "1px solid var(--k-line)",
            padding: "4px 10px",
            fontSize: 11,
            cursor: "not-allowed",
          }}
        >
          coming soon
        </button>
      ) : (
        <span
          className="font-mono"
          data-agent-status-chip=""
          style={{
            alignSelf: "flex-start",
            color,
            border: `1px solid ${color}`,
            padding: "4px 10px",
            fontSize: 11,
          }}
        >
          {chipText}
        </span>
      )}
    </div>
  );
}
