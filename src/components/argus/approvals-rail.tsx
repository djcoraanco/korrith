import type { Initiative } from "@prisma/client";
import Link from "next/link";
import { ShieldAlert, Check, X, Clock, ArrowRight } from "lucide-react";

import { severityColor, agentLabel } from "@/lib/insights";
import { relativeTime } from "@/lib/utils";
import {
  approveInitiativeAction,
  dismissInitiativeAction,
} from "@/app/(dashboard)/argus/actions";

/*
 * The approvals rail: the live queue of Initiatives from the spine. There is no
 * remediation or verification engine yet, so an approval is honest about that:
 * approving creates a tracked task that stays "approved · awaiting remediation",
 * never "done" and never "verified". Dismiss declines it. A system supersede
 * (coherence) is labeled distinctly as auto-resolved. Bound to real data, no mock
 * rows. Every color resolves to a token.
 */

function severityToneToken(s: Initiative["severity"]) {
  return `var(--k-${severityColor(s)})`;
}

// A coherence supersede sets this marker as the decider, so it can be told apart
// from a user dismiss.
const AUTO_MARK = "argus-coherence";

function ApprovalRow({ item }: { item: Initiative }) {
  const sev = severityToneToken(item.severity);
  const autoResolved = item.status === "dismissed" && item.decidedBy === AUTO_MARK;
  // No engine exists, so approved/executing/done all read as one honest tracked
  // state. Nothing is ever shown as executing or verified.
  const approved = item.status === "approved" || item.status === "executing" || item.status === "done";
  return (
    <div style={{ borderBottom: "1px solid var(--k-line)", padding: "12px 14px" }}>
      <div style={{ display: "flex", alignItems: "flex-start", gap: 9 }}>
        <ShieldAlert size={14} color={sev} style={{ marginTop: 2, flexShrink: 0 }} />
        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ fontSize: 13, color: "var(--k-text)", lineHeight: 1.35 }}>{item.title}</div>
          <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3, lineHeight: 1.5, wordBreak: "break-word" }}>
            {agentLabel(item.sourceAgent)} · {item.proposedAction}
          </div>
        </div>
      </div>
      <div style={{ marginTop: 9 }}>
        {item.status === "pending" ? (
          <div style={{ display: "flex", gap: 7 }}>
            <form action={approveInitiativeAction}>
              <input type="hidden" name="id" value={item.id} />
              <button
                type="submit"
                className="font-mono"
                style={{ display: "flex", alignItems: "center", gap: 5, background: "var(--k-blue)", color: "var(--k-on-blue)", border: "none", padding: "5px 11px", fontSize: 11.5, fontWeight: 500, cursor: "pointer" }}
              >
                <Check size={12} /> Approve
              </button>
            </form>
            <form action={dismissInitiativeAction}>
              <input type="hidden" name="id" value={item.id} />
              <button
                type="submit"
                className="font-mono"
                style={{ display: "flex", alignItems: "center", gap: 5, background: "transparent", color: "var(--k-sub)", border: "1px solid var(--k-line)", padding: "5px 10px", fontSize: 11.5, cursor: "pointer" }}
              >
                <X size={12} /> Dismiss
              </button>
            </form>
          </div>
        ) : approved ? (
          <div className="font-mono" style={{ display: "flex", alignItems: "center", gap: 5, fontSize: 11, color: "var(--k-amber)" }}>
            <Clock size={12} /> approved · awaiting remediation
            {item.decidedAt ? (
              <span style={{ color: "var(--k-faint)", marginLeft: 4 }}>{relativeTime(item.decidedAt)}</span>
            ) : null}
          </div>
        ) : autoResolved ? (
          <div className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
            auto-resolved · superseded
          </div>
        ) : (
          <div className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
            dismissed
          </div>
        )}
      </div>
    </div>
  );
}

export function ApprovalsRail({ items, viewAllCount }: { items: Initiative[]; viewAllCount?: number }) {
  if (items.length === 0) {
    return (
      <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", padding: 14, textAlign: "center", lineHeight: 1.6 }}>
        No initiatives right now.
        <br />
        Argus proposes, you approve.
      </div>
    );
  }
  return (
    <>
      {items.map((item) => (
        <ApprovalRow key={item.id} item={item} />
      ))}
      {viewAllCount != null ? (
        <Link
          href="/approvals"
          className="font-mono"
          style={{ display: "flex", alignItems: "center", justifyContent: "center", gap: 5, fontSize: 11, color: "var(--k-blue)", padding: 14, borderTop: "1px solid var(--k-line)" }}
        >
          view all ({viewAllCount}) <ArrowRight size={12} />
        </Link>
      ) : (
        <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", padding: 14, textAlign: "center", lineHeight: 1.6 }}>
          Argus proposes, you approve.
          <br />
          Nothing runs without your yes.
        </div>
      )}
    </>
  );
}
