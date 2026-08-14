import { Boxes, Plus, Gem, Users, Share2 } from "lucide-react";

import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import { assetsForScope } from "@/lib/asset-record";
import { buildAssetGraph, assetGraphPortfolio } from "@/lib/exposure-graph";
import { Panel } from "@/components/instrument/instrument";
import { ASSET_TYPES } from "@/app/(dashboard)/assets/asset-types";
import { RegisterAssetForm, MarkAssetControl, OwnershipChip, DeclareRelationshipForm, RelationshipChip } from "@/app/(dashboard)/assets/client";

/*
 * The Assets page (Portfolio group). The AssetRecord's first UI home: register an asset of ANY type and
 * mark any asset crown-jewel with a data-sensitivity lifetime. PHASE-CORRECT: it reads the AssetRecord
 * (created by the foundation phase) and switches NO existing reader; the only transitional coupling is a
 * website asset's mark syncing through to its linked Site. Additive alongside Websites (unchanged).
 *
 * A CLIENT scope sees that client's assets in full with the controls; the ESTATE scope sees the portfolio
 * roll-up of per-client COUNTS only (no single client's asset detail), plus a register form with a client
 * picker. Honest states throughout: honest-null identifier, asserted-vs-verified ownership, and a
 * non-website asset shown honestly as composing into the exposure graph in a later step.
 */
export const dynamic = "force-dynamic";

const TYPE_LABEL = new Map(ASSET_TYPES.map((t) => [t.value, t.label]));

export default async function AssetsPage() {
  const t = await requireTenant();
  const scope = await getActiveScope(t);
  const data = await assetsForScope(t.orgId, scope);
  const clients = await prisma.client.findMany({ where: { orgId: t.orgId }, orderBy: { name: "asc" }, select: { id: true, name: true } });

  if (data.kind === "client") {
    // The asset overlay of the exposure graph (additive structure): non-website asset nodes and their
    // grounded, operator-declared relationships. A website asset is its Site, never a duplicate node.
    const assetGraph = await buildAssetGraph(t.orgId, data.clientId, data.clientName);
    const edgesByFrom = new Map<string, typeof assetGraph.edges>();
    for (const e of assetGraph.edges) {
      const arr = edgesByFrom.get(e.from) ?? [];
      arr.push(e);
      edgesByFrom.set(e.from, arr);
    }
    const nonWebsiteAssets = data.assets.filter((a) => a.type !== "website").map((a) => ({ id: a.id, name: a.name }));
    const clientSites = await prisma.site.findMany({ where: { orgId: t.orgId, clientId: data.clientId }, orderBy: { name: "asc" }, select: { id: true, name: true } });

    return (
      <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
        <Panel
          icon={Boxes}
          title="Assets"
          right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{data.clientName} · {data.assets.length} assets</span>}
        >
          {data.assets.length === 0 ? (
            <div className="px-5 py-10 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
              No assets registered yet for this client. Register one below.
            </div>
          ) : (
            data.assets.map((a, i) => (
              <div key={a.id} style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
                <div className="flex flex-wrap items-center gap-3 px-5 py-3">
                  <span style={{ width: 7, height: 7, borderRadius: 9, background: a.crownJewel ? "var(--k-amber)" : "var(--k-line)" }} />
                  <span style={{ fontSize: 14, flex: "1 1 220px", minWidth: 0, color: "var(--k-text)" }}>
                    {a.crownJewel ? <Gem size={12} style={{ display: "inline", marginRight: 5, color: "var(--k-amber)" }} /> : null}
                    {a.name}
                  </span>
                  <span className="font-mono" style={{ fontSize: 10.5, color: "var(--k-sub)", border: "1px solid var(--k-line)", padding: "1px 6px", borderRadius: 3 }}>
                    {TYPE_LABEL.get(a.type) ?? a.type}
                  </span>
                  <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)", fontStyle: a.identifier ? "normal" : "italic" }}>
                    {a.identifier ?? "no network identifier"}
                  </span>
                  <span className="font-mono" style={{ fontSize: 10.5, color: "var(--k-sub)" }}>
                    {a.dataSensitivityYears != null ? `${a.dataSensitivityYears}y sensitive` : "lifetime unset"}
                  </span>
                  <OwnershipChip verified={a.ownershipVerified} />
                </div>
                <MarkAssetControl assetId={a.id} type={a.type} crownJewel={a.crownJewel} dataSensitivityYears={a.dataSensitivityYears} />
              </div>
            ))
          )}
        </Panel>

        <Panel icon={Plus} title="Register an asset">
          <RegisterAssetForm clients={clients} lockClientId={data.clientId} />
        </Panel>

        <Panel
          icon={Share2}
          title="Asset relationships · exposure graph"
          right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{assetGraph.nodes.length} nodes · {assetGraph.edges.length} edges · {assetGraph.isolatedNodeIds.length} isolated</span>}
        >
          <div className="font-mono" style={{ padding: "10px 16px", fontSize: 10, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
            Non-website assets are nodes in the exposure graph; a website asset is represented by its site, never a
            duplicate node. A node with no declared relationship is isolated: present in the graph but with no
            reachability path (no fabricated edge). Declared relationships are operator-declared candidates and
            compose into the graph reasoning in a later step.
          </div>
          {assetGraph.nodes.length === 0 ? (
            <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
              No non-website assets yet. Register a non-website asset to add a node to the exposure graph.
            </div>
          ) : (
            assetGraph.nodes.map((n, i) => {
              const edges = edgesByFrom.get(n.id) ?? [];
              return (
                <div key={n.id} className="px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
                  <div className="flex flex-wrap items-center gap-3">
                    <span style={{ width: 7, height: 7, borderRadius: 9, background: n.isolated ? "var(--k-line)" : "var(--k-cyan)" }} />
                    <span style={{ fontSize: 13, color: "var(--k-text)", flex: "1 1 200px", minWidth: 0 }}>{n.label}</span>
                    <span className="font-mono" style={{ fontSize: 10.5, color: "var(--k-sub)", border: "1px solid var(--k-line)", padding: "1px 6px", borderRadius: 3 }}>{TYPE_LABEL.get(n.type) ?? n.type}</span>
                    {n.isolated ? (
                      <span className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)" }}>isolated · no reachability</span>
                    ) : null}
                  </div>
                  {edges.length > 0 ? (
                    <div style={{ marginTop: 6, marginLeft: 17, display: "flex", flexDirection: "column", gap: 3 }}>
                      {edges.map((e) => (
                        <RelationshipChip key={e.id} relation={e.relation} toLabel={e.toLabel} toKind={e.toKind} candidate={e.candidate} />
                      ))}
                    </div>
                  ) : null}
                </div>
              );
            })
          )}
          <div style={{ borderTop: "1px solid var(--k-line)" }}>
            <DeclareRelationshipForm assets={nonWebsiteAssets} sites={clientSites} />
          </div>
        </Panel>
      </div>
    );
  }

  // Estate: per-client counts only (no single client's asset detail), plus a register form.
  const graphPortfolio = await assetGraphPortfolio(t.orgId);
  const graphCountByClient = new Map(graphPortfolio.clients.map((c) => [c.clientId, c]));
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <Panel
        icon={Boxes}
        title="Assets"
        right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>portfolio · {data.totalAssets} assets across {data.rollup.length} clients</span>}
      >
        <div className="font-mono" style={{ padding: "10px 16px", fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)" }}>
          The estate portfolio shows per-client asset counts only. Switch into a client&apos;s profile to see and
          mark its assets.
        </div>
        {data.rollup.length === 0 ? (
          <div className="px-5 py-10 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>No clients yet.</div>
        ) : (
          data.rollup.map((c, i) => {
            const g = graphCountByClient.get(c.clientId);
            return (
              <div key={c.clientId} className="flex flex-wrap items-center gap-3 px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
                <Users size={13} color="var(--k-faint)" />
                <span style={{ fontSize: 14, flex: "1 1 200px", minWidth: 0, color: "var(--k-text)" }}>{c.clientName}</span>
                <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", width: 90, textAlign: "right" }}>{c.assetCount} assets</span>
                <span className="font-mono" style={{ fontSize: 11, color: c.crownJewelCount > 0 ? "var(--k-amber)" : "var(--k-faint)", width: 110, textAlign: "right" }}>{c.crownJewelCount} crown jewels</span>
                <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)", width: 100, textAlign: "right" }}>{c.verifiedCount} verified</span>
                <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)", width: 150, textAlign: "right" }}>{g?.edgeCount ?? 0} edges · {g?.isolatedCount ?? 0} isolated</span>
              </div>
            );
          })
        )}
      </Panel>

      <Panel icon={Plus} title="Register an asset">
        {clients.length === 0 ? (
          <div className="px-5 py-6 font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>Add a client first, then register assets to it.</div>
        ) : (
          <RegisterAssetForm clients={clients} />
        )}
      </Panel>
    </div>
  );
}
