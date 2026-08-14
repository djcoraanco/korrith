import { Eye, Check } from "lucide-react";

import { requireOperator } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import { openInsightCount, reconcileFindings } from "@/lib/insights";
import { listInitiatives, pendingInitiativeCount, countInitiatives } from "@/lib/initiatives";
import { agents } from "@/lib/agents/registry";
import { getActiveScope } from "@/lib/profile";
import { ArgusBrain } from "@/components/argus/argus-brain";
import { ApprovalsRail } from "@/components/argus/approvals-rail";
import { ClientArgus } from "@/components/argus/client-argus";

function greeting() {
  const h = new Date().getHours();
  return h < 12 ? "Good morning" : h < 18 ? "Good afternoon" : "Good evening";
}

export default async function ArgusPage() {
  const t = await requireOperator();

  // Per-client Argus: when a client profile is selected, the operator gets an
  // Argus scoped to that client only. Estate Argus keeps the estate-wide view.
  const scope = await getActiveScope(t);
  if (scope.kind === "client") {
    return <ClientArgus orgId={t.orgId} clientId={scope.clientId} clientName={scope.clientName} />;
  }

  // Reconcile before the estate counts and approvals are read, so contradictory
  // or duplicate findings never inflate the open count or the approvals rail.
  await reconcileFindings(t.orgId);

  const [clients, sites, checks, open, pendingCount, pending, recent, initiativeTotal] = await Promise.all([
    prisma.client.count({ where: { orgId: t.orgId } }),
    prisma.site.count({ where: { orgId: t.orgId } }),
    prisma.event.count({ where: { orgId: t.orgId } }),
    openInsightCount(t.orgId),
    pendingInitiativeCount(t.orgId),
    listInitiatives(t.orgId, ["pending"]),
    listInitiatives(t.orgId, ["approved", "executing", "done", "dismissed"], 8),
    countInitiatives(t.orgId),
  ]);

  const name = (t.name || t.email).split(/[\s@]+/)[0];
  const date = new Date().toDateString().toUpperCase();
  const agentCount = Object.keys(agents).length;
  const pad = (n: number) => n.toString().padStart(2, "0");

  return (
    <div
      style={{
        // Fill the scroll area with a definite height (flex child of <main>) and
        // allow shrink (minHeight:0). A definite height is what lets the hero
        // center and the approvals rail scroll internally instead of a tall rail
        // forcing the whole row taller than the viewport and pushing the hero down.
        flex: 1,
        minHeight: 0,
        display: "flex",
        border: "1px solid var(--k-line)",
        background: "var(--k-ink)",
      }}
    >
      <div
        className="relative dark"
        style={{ flex: 1, minWidth: 0, minHeight: 0, overflow: "hidden", background: "var(--k-ink)" }}
      >
        {/* Full-bleed Argus hero: the brain and eye fill the entire content region edge to
            edge (the canvas resizes to the full area via its ResizeObserver), with the
            header, greeting, status, stats and Run sweep control overlaid on the dark panel. */}
        <ArgusBrain />

        <div style={{ position: "absolute", top: 20, left: 20, right: 20, zIndex: 5, display: "flex", alignItems: "center", gap: 12, pointerEvents: "none" }}>
          <span
            style={{ display: "flex", alignItems: "center", justifyContent: "center", width: 28, height: 28, background: "var(--k-blue)" }}
          >
            <Eye size={15} color="var(--k-on-blue)" />
          </span>
          <div style={{ flex: 1 }}>
            <div className="font-mono" style={{ fontSize: 12, letterSpacing: "0.14em", color: "var(--k-text)" }}>
              ARGUS
            </div>
            <div className="font-mono" style={{ fontSize: 9, color: "var(--k-faint)", letterSpacing: "0.12em" }}>
              all roads lead to Argus
            </div>
          </div>
          <span
            className="font-mono"
            style={{ fontSize: 10, color: "var(--k-green)", display: "flex", alignItems: "center", gap: 5 }}
          >
            <span style={{ width: 6, height: 6, borderRadius: 9, background: "var(--k-green)" }} />
            armed · listening
          </span>
        </div>

        {/* Greeting overlaid directly above the iris, which sits at the region center. */}
        <div style={{ position: "absolute", left: 0, right: 0, bottom: "58%", textAlign: "center", zIndex: 5, pointerEvents: "none" }}>
          <div className="font-mono" style={{ fontSize: 9.5, color: "var(--k-faint)", letterSpacing: "0.16em" }}>
            {date}
          </div>
          <div style={{ fontSize: 30, fontWeight: 300, marginTop: 4, color: "var(--k-text)" }}>
            {greeting()}, <span style={{ color: "var(--k-cyan)" }}>{name}.</span>
          </div>
        </div>

        {/* Stats line, just above the Run sweep control at the bottom of the brain. */}
        <div style={{ position: "absolute", left: 0, right: 0, bottom: 50, textAlign: "center", zIndex: 5, pointerEvents: "none" }}>
          <div className="font-mono" style={{ fontSize: 9.5, color: "var(--k-faint)" }}>
            <span style={{ color: "var(--k-cyan)" }}>{pad(clients)}</span> clients ·{" "}
            <span style={{ color: "var(--k-cyan)" }}>{pad(sites)}</span> sites ·{" "}
            <span style={{ color: "var(--k-cyan)" }}>{pad(checks)}</span> checks ·{" "}
            <span style={{ color: open > 0 ? "var(--k-amber)" : "var(--k-cyan)" }}>{pad(open)}</span> insights ·{" "}
            <span style={{ color: "var(--k-cyan)" }}>{pad(agentCount)}</span> agents
          </div>
        </div>
      </div>

      <div style={{ width: 320, minHeight: 0, borderLeft: "1px solid var(--k-line)", background: "var(--k-panel)", display: "flex", flexDirection: "column" }}>
        <div
          style={{ display: "flex", alignItems: "center", gap: 8, padding: "13px 14px", borderBottom: "1px solid var(--k-line)" }}
        >
          <Check size={14} color="var(--k-cyan)" />
          <span style={{ fontSize: 13, flex: 1, color: "var(--k-text)" }}>Approvals</span>
          <span className="font-mono" style={{ fontSize: 10, color: pendingCount ? "var(--k-amber)" : "var(--k-faint)" }}>
            {pendingCount} pending
          </span>
        </div>
        <div style={{ flex: 1, overflowY: "auto" }}>
          <ApprovalsRail items={[...pending, ...recent]} viewAllCount={initiativeTotal} />
        </div>
      </div>
    </div>
  );
}
