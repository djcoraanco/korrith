import { Eye, Check } from "lucide-react";

import { requireTenant } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import { openInsightCount, reconcileFindings } from "@/lib/insights";
import { listInitiatives, pendingInitiativeCount, countInitiatives } from "@/lib/initiatives";
import { agents } from "@/lib/agents/registry";
import { getActiveScope } from "@/lib/profile";
import { ArgusWeb } from "@/components/argus/argus-web";
import { ApprovalsRail } from "@/components/argus/approvals-rail";
import { ClientArgus } from "@/components/argus/client-argus";

function greeting() {
  const h = new Date().getHours();
  return h < 12 ? "Good morning" : h < 18 ? "Good afternoon" : "Good evening";
}

export default async function ArgusPage() {
  const t = await requireTenant();

  // Per-client Argus: when a client profile is selected, the operator gets an
  // Argus scoped to that client only. Estate Argus keeps the estate-wide view.
  const scope = await getActiveScope(t.orgId);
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
        className="relative"
        style={{ flex: 1, minWidth: 0, minHeight: 0, overflow: "hidden", display: "flex", flexDirection: "column", padding: 20 }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 12, position: "relative", zIndex: 2 }}>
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

        {/* Hero: the iris is the dead center. The eye + constellation live in one
            bounded box centered in the content area (grid place-items center), and
            the greeting is overlaid directly above the iris. Because the iris is
            the box center and the box is centered, the iris is the viewport center
            at any height, with no dead gap above or below. */}
        <div
          style={{
            flex: 1,
            minHeight: 0,
            position: "relative",
            zIndex: 2,
            display: "grid",
            placeItems: "center",
            overflow: "hidden",
          }}
        >
          <div style={{ position: "relative", width: "min(640px, 92%)", aspectRatio: "9 / 8", maxHeight: "100%" }}>
            <ArgusWeb />
            <div style={{ position: "absolute", left: 0, right: 0, bottom: "58%", textAlign: "center", zIndex: 3, pointerEvents: "none" }}>
              <div className="font-mono" style={{ fontSize: 9.5, color: "var(--k-faint)", letterSpacing: "0.16em" }}>
                {date}
              </div>
              <div style={{ fontSize: 30, fontWeight: 300, marginTop: 4, color: "var(--k-text)" }}>
                {greeting()}, <span style={{ color: "var(--k-cyan)" }}>{name}.</span>
              </div>
            </div>
          </div>
        </div>

        <div style={{ position: "relative", zIndex: 2, textAlign: "center" }}>
          <div
            className="font-mono"
            style={{ fontSize: 10, color: "var(--k-sub)", marginBottom: 10, display: "inline-flex", gap: 5, alignItems: "center" }}
          >
            say{" "}
            <span style={{ color: "var(--k-cyan)", border: "1px solid var(--k-line)", padding: "1px 6px" }}>Argus</span>{" "}
            from anywhere
          </div>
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
