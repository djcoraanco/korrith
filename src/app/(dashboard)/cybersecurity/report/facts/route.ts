import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { buildReportModel, type Scope } from "@/lib/report/model";
import { buildDeckSpec } from "@/lib/report/pptx";

/*
 * A machine-readable view of the report, profile aware: the key facts of the
 * report MODEL (what the PDF reads) alongside the DECK spec derived from the same
 * model (what the PPTX renders). The pptx content-parity test asserts the two
 * agree and that the generated deck reflects them. Profile-scoped, so a client
 * caller only ever sees client facts (no estate internals).
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  const tenant = await requireTenant();
  const active = await getActiveScope(tenant.orgId);
  const scope: Scope = active.kind === "client" ? { kind: "client", clientId: active.clientId, clientName: active.clientName } : { kind: "estate" };
  const model = await buildReportModel(tenant.orgId, tenant.orgName, scope);
  const deck = buildDeckSpec(model);

  const compFamilies = (fams: { framework: string; families?: string[] }[]) => fams.map((c) => `${c.framework}:${(c.families ?? []).join("|")}`);

  // The crowdsec breakdown as a compact, assertable fact (null when unavailable). The
  // PDF model and the deck spec share the same CapabilityCoverage source, so this is the
  // same on both surfaces, which the parity test checks (no divergence between PDF and
  // PPTX, and the community-versus-local split is carried, not just the count).
  const crowdsecFact = (caps: { id: string; crowdsec: { total: number; community: number; localDetections: number; topScenarios: { scenario: string; count: number }[] } | null }[]) => {
    const c = caps.find((x) => x.id === "crowdsec")?.crowdsec;
    return c ? { total: c.total, community: c.community, local: c.localDetections, scenarios: c.topScenarios.length } : null;
  };

  const facts = {
    scope: model.scope,
    model: {
      score: model.postureScore,
      grade: model.postureGrade,
      domains: model.domains,
      index: model.index.map((r) => `${r.fid}:${r.sevLabel}`),
      roadmap: model.roadmap.map((r) => r.fid),
      compliance: compFamilies(model.compliance.map((c) => ({ framework: c.framework, families: [...c.failingControls.map((f) => f.ctrl), ...c.passingControls] }))),
      operationalTitles: model.operational.map((o) => o.title),
      detailFids: model.findings.map((f) => f.fid),
      // Each detailed finding's resolved client/brand attribution (fid:label), so the
      // PDF/deck parity of the shared domain-to-brand resolver is assertable, and so the
      // attribution-test can confirm every finding resolves to a brand or the estate label.
      findingAttribution: model.findings.map((f) => `${f.fid}:${f.attribution.label}`),
      // Layer 2 capability coverage as id:state, so the deck/model parity and the
      // per-profile state (roadmap on a client for the host-gated set) are assertable.
      capabilities: model.capabilities.map((c) => `${c.id}:${c.state}`),
      quantum: {
        enough: model.quantum.enough,
        status: model.quantum.status,
        assessed: model.quantum.assessedDomains,
        total: model.quantum.totalDomains,
        boundary: model.quantum.boundary,
        domains: model.quantum.readouts.map((d) => d.domain),
        // Per-domain cert key + signature alg, so the QR cert-key parity (page vs
        // PDF vs deck) is assertable: all three render these exact values.
        certs: model.quantum.readouts.map((d) => `${d.domain}|${d.certificate.value}|${d.signatureAlgorithm.value}`),
      },
      // Layer 2 posture trend (enough-state + point count) and the open Layer 2
      // roadmap count, so the PDF/deck parity of the Layer 2 surface is assertable.
      layer2Trend: { enough: model.layer2Trend.enough, points: model.layer2Trend.points.length, roadmap: model.layer2Roadmap.length },
      // The crowdsec origin/scenario breakdown (null when unavailable), so the PDF/deck
      // parity of the breakdown is assertable and never diverges between surfaces.
      crowdsec: crowdsecFact(model.capabilities),
      // The KEV + EPSS prioritization summary, so the PDF/deck parity of the enrichment
      // is assertable (honest availability, never fabricated).
      kev: model.sbom.reachability.kev,
      // The EOL context summary (assessed/available + counts), so the PDF/deck parity of
      // the os-patch EOL extension is assertable on both profiles.
      eol: { assessed: model.osPatch.eol.assessed, available: model.osPatch.eol.available, eolCount: model.osPatch.eol.eolCount, outdatedCount: model.osPatch.eol.outdatedCount, items: model.osPatch.eol.items.length },
    },
    deck: {
      score: deck.score,
      grade: deck.grade,
      index: deck.index.map((r) => `${r.fid}:${r.sevLabel}`),
      roadmap: deck.roadmap.map((r) => r.fid),
      compliance: compFamilies(deck.compliance),
      operationalTitles: deck.operational.map((o) => o.title),
      detailFids: deck.findings.map((f) => f.fid),
      findingAttribution: deck.findings.map((f) => `${f.fid}:${f.attribution}`),
      capabilities: deck.capabilities.map((c) => `${c.id}:${c.state}`),
      quantum: {
        enough: deck.quantum.enough,
        boundary: deck.quantum.boundary,
        domains: deck.quantum.readouts.map((d) => d.domain),
        certs: deck.quantum.readouts.map((d) => `${d.domain}|${d.certificate}|${d.signatureAlgorithm}`),
      },
      layer2Trend: { enough: deck.layer2Trend.enough, points: deck.layer2Trend.points.length, roadmap: deck.layer2Roadmap.length },
      crowdsec: crowdsecFact(deck.capabilities),
      kev: deck.sbom.reachability.kev,
      eol: { assessed: deck.osPatch.eol.assessed, available: deck.osPatch.eol.available, eolCount: deck.osPatch.eol.eolCount, outdatedCount: deck.osPatch.eol.outdatedCount, items: deck.osPatch.eol.items.length },
    },
  };
  return new Response(JSON.stringify(facts), { headers: { "content-type": "application/json", "cache-control": "no-store" } });
}
