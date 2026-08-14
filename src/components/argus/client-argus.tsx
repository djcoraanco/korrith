import { Eye, Check } from "lucide-react";

import { prisma } from "@/lib/prisma";
import { insightsForClient, reconcileFindings } from "@/lib/insights";
import { listInitiativesForClient, pendingInitiativeCountForClient } from "@/lib/initiatives";
import { ArgusWeb } from "@/components/argus/argus-web";
import { ApprovalsRail } from "@/components/argus/approvals-rail";
import { ClientSweepButton } from "@/components/dashboard/posture-actions";

/*
 * Per-client Argus: the operator runs Argus over one client's own estate. The
 * eye is shared presentation; everything bound to data is scoped to this client
 * only (its sites, its findings, its approvals). The Run sweep control runs the
 * real client-scoped sweep. Estate Argus keeps its own page unchanged.
 */
export async function ClientArgus({
  orgId,
  clientId,
  clientName,
}: {
  orgId: string;
  clientId: string;
  clientName: string;
}) {
  const sites = await prisma.site.findMany({ where: { orgId, clientId }, select: { id: true } });
  const siteIds = sites.map((s) => s.id);

  // Reconcile before the client's findings are read, so a contradictory or
  // duplicate finding never reaches this client Argus view. Idempotent.
  await reconcileFindings(orgId);

  const [findings, pending, recent, pendingCount] = await Promise.all([
    insightsForClient(orgId, clientId, siteIds),
    listInitiativesForClient(orgId, clientId, siteIds, ["pending"]),
    listInitiativesForClient(orgId, clientId, siteIds, ["approved", "executing", "done", "dismissed"], 8),
    pendingInitiativeCountForClient(orgId, clientId, siteIds),
  ]);
  const pad = (n: number) => n.toString().padStart(2, "0");

  return (
    <div
      style={{
        // Definite height from <main> so the hero centers and the rail scrolls
        // internally (see estate Argus for the full note).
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
          <span style={{ display: "flex", alignItems: "center", justifyContent: "center", width: 28, height: 28, background: "var(--k-blue)" }}>
            <Eye size={15} color="var(--k-on-blue)" />
          </span>
          <div style={{ flex: 1 }}>
            <div className="font-mono" style={{ fontSize: 12, letterSpacing: "0.14em", color: "var(--k-text)" }}>
              ARGUS · {clientName.toUpperCase()}
            </div>
            <div className="font-mono" style={{ fontSize: 9, color: "var(--k-faint)", letterSpacing: "0.12em" }}>
              external assessment, scoped to this client
            </div>
          </div>
          <ClientSweepButton clientId={clientId} />
        </div>

        {/* Hero: iris dead center, greeting overlaid above it (see estate Argus). */}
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
              <div style={{ fontSize: 30, fontWeight: 300, marginTop: 4, color: "var(--k-text)" }}>
                Argus for <span style={{ color: "var(--k-cyan)" }}>{clientName}.</span>
              </div>
            </div>
          </div>
        </div>

        <div style={{ position: "relative", zIndex: 2, textAlign: "center" }}>
          <div className="font-mono" style={{ fontSize: 9.5, color: "var(--k-faint)" }}>
            <span style={{ color: "var(--k-cyan)" }}>{pad(sites.length)}</span> sites ·{" "}
            <span style={{ color: findings.length > 0 ? "var(--k-amber)" : "var(--k-cyan)" }}>{pad(findings.length)}</span> open findings
          </div>
        </div>
      </div>

      <div style={{ width: 320, minHeight: 0, borderLeft: "1px solid var(--k-line)", background: "var(--k-panel)", display: "flex", flexDirection: "column" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "13px 14px", borderBottom: "1px solid var(--k-line)" }}>
          <Check size={14} color="var(--k-cyan)" />
          <span style={{ fontSize: 13, flex: 1, color: "var(--k-text)" }}>Approvals</span>
          <span className="font-mono" style={{ fontSize: 10, color: pendingCount ? "var(--k-amber)" : "var(--k-faint)" }}>
            {pendingCount} pending
          </span>
        </div>
        <div style={{ flex: 1, overflowY: "auto" }}>
          <ApprovalsRail items={[...pending, ...recent]} />
        </div>
      </div>
    </div>
  );
}
