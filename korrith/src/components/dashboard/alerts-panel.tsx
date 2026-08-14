import { BellRing, Bell } from "lucide-react";
import type { Alert } from "@prisma/client";

import { Panel, toneColor } from "@/components/instrument/instrument";
import { severityColor } from "@/lib/insights";
import { alertDeliveryConfigured } from "@/lib/alerts";
import { relativeTime } from "@/lib/utils";

/*
 * Security alerts log, shared by the estate and client dashboards. Shows the real
 * alerts raised by the scheduled pipeline on threshold breaches (cert expiry, a
 * new high/critical finding, a posture-score drop), so they are visible in the
 * app and not only in a webhook. Active alerts read in their severity colour;
 * cleared ones are dimmed. The dispatch channel is shown honestly, including
 * "not dispatched (no channel configured)" when no webhook is set. Same component,
 * both profiles; the caller passes scope-correct alerts so a client never sees
 * another client's or the estate's.
 */

const TYPE_LABEL: Record<string, string> = {
  cert_expiry: "certificate expiry",
  new_finding: "new finding",
  score_drop: "posture drop",
  impersonation_domain: "impersonation domain",
  discovered_asset: "discovered asset",
};

function channelLabel(via: string): string {
  if (via === "webhook") return "sent via webhook";
  if (via === "webhook-failed") return "webhook delivery failed";
  if (via === "none") return "not dispatched (no channel configured)";
  return `sent via ${via}`;
}

export function AlertsPanel({ alerts }: { alerts: Alert[] }) {
  const active = alerts.filter((a) => a.status === "active");
  // Honest delivery status, read from the environment at render. White-labeled:
  // the delivery pipe is never named, only its state is reported.
  const delivery = alertDeliveryConfigured() ? "alert delivery: webhook connected" : "alert delivery: in-app only";
  return (
    <Panel
      icon={active.length ? BellRing : Bell}
      title="Security alerts"
      right={
        <span className="font-mono" style={{ fontSize: 11, color: active.length ? "var(--k-amber)" : "var(--k-faint)" }}>
          {active.length} active
        </span>
      }
    >
      <div
        className="px-5 py-2 font-mono"
        data-alert-delivery=""
        style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)" }}
      >
        {delivery}
      </div>
      {alerts.length === 0 ? (
        <div className="px-5 py-8 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
          No alerts. The scheduled sweep raises one only on a real threshold breach.
        </div>
      ) : (
        alerts.map((a, i) => {
          const cleared = a.status !== "active";
          const c = toneColor(severityColor(a.severity));
          return (
            <div
              key={a.id}
              className="flex items-start gap-3 px-5 py-3"
              style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none", opacity: cleared ? 0.55 : 1 }}
            >
              <span style={{ width: 3, alignSelf: "stretch", background: cleared ? "var(--k-faint)" : c }} />
              <div className="min-w-0 flex-1">
                <div style={{ fontSize: 14, color: "var(--k-text)", lineHeight: 1.35 }}>{a.title}</div>
                {a.detail ? (
                  <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", marginTop: 3, lineHeight: 1.5 }}>{a.detail}</div>
                ) : null}
                <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3 }}>
                  {TYPE_LABEL[a.type] ?? a.type} · {a.severity} · {channelLabel(a.dispatchedVia)}
                </div>
              </div>
              <div className="flex flex-col items-end" style={{ gap: 4 }}>
                <span className="font-mono" style={{ fontSize: 10, color: cleared ? "var(--k-faint)" : c }}>
                  {cleared ? "cleared" : "active"}
                </span>
                <span className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)" }}>
                  {relativeTime(cleared && a.clearedAt ? a.clearedAt : a.createdAt)}
                </span>
              </div>
            </div>
          );
        })
      )}
    </Panel>
  );
}
