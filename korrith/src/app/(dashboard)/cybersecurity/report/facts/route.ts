import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { buildReportModel, type Scope } from "@/lib/report/model";
import { buildDeckSpec } from "@/lib/report/pptx";
import { buildOnePager } from "@/lib/report/one-pager";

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
  const active = await getActiveScope(tenant);
  const scope: Scope = active.kind === "client" ? { kind: "client", clientId: active.clientId, clientName: active.clientName } : { kind: "estate" };
  const model = await buildReportModel(tenant.orgId, tenant.orgName, scope);
  const deck = buildDeckSpec(model);
  const onepager = buildOnePager(model);

  const compFamilies = (fams: { framework: string; families?: string[] }[]) => fams.map((c) => `${c.framework}:${(c.families ?? []).join("|")}`);

  // The crowdsec breakdown as a compact, assertable fact (null when unavailable). The
  // PDF model and the deck spec share the same CapabilityCoverage source, so this is the
  // same on both surfaces, which the parity test checks (no divergence between PDF and
  // PPTX, and the community-versus-local split is carried, not just the count).
  const crowdsecFact = (caps: { id: string; crowdsec: { total: number; community: number; localDetections: number; topScenarios: { scenario: string; count: number }[] } | null }[]) => {
    const c = caps.find((x) => x.id === "crowdsec")?.crowdsec;
    return c ? { total: c.total, community: c.community, local: c.localDetections, scenarios: c.topScenarios.length } : null;
  };

  // Q1 -- PQC regulatory-deadline clock facts. The PDF model and the deck spec share the SAME
  // pqcDeadlineClock (the deck carries it verbatim), so these agree, which the parity test checks. The
  // invariants the facts make assertable: a client's frameworks carry a status; an APPLICABLE dated framework
  // carries a cited source; an UNKNOWN framework is present but is never in the applicable set (never a
  // must-comply); the estate carries counts only (no per-framework client detail).
  const pqcClockFact = (p: typeof model.pqcDeadlineClock) => ({
    scope: p.scope,
    applicableCount: p.applicableCount,
    frameworkCount: p.frameworks.length,
    countRows: p.frameworkCounts.length,
    statuses: p.frameworks.map((f) => `${f.id}:${f.status}`),
    datedApplicable: p.frameworks.filter((f) => f.status === "applicable" && f.date).map((f) => `${f.id}:${f.source}`),
    unknownIds: p.frameworks.filter((f) => f.status === "unknown").map((f) => f.id),
    countUnknown: p.frameworkCounts.map((f) => `${f.id}:${f.unknown}`),
  });

  // Q3b + Q3c -- PQ readiness facts. The PDF model + the deck share the SAME pqcReadiness (deck verbatim), so
  // these agree (parity). The invariants they make assertable: the own attestation NEVER reads PQ-ready
  // (ownPostQuantum stays false, ownState is classical-pending-pq); code-signing is honest-unavailable and
  // carries its LMS/XMSS recommendation. Org-level, so identical on both scopes (no client boundary concern).
  const pqcReadinessFact = (p: typeof model.pqcReadiness) => ({
    ownAvailable: p.ownAttestation.available,
    ownAlgorithm: p.ownAttestation.currentAlgorithm,
    ownPostQuantum: p.ownAttestation.postQuantum,
    ownState: p.ownAttestation.state,
    ownSwapPoints: p.ownAttestation.swapPoints.length,
    codeSigningState: p.codeSigning.state,
    codeSigningAvailable: p.codeSigning.available,
    codeSigningRecommended: p.codeSigning.citation.recommended,
  });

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
      // Impersonation kill chain facts (the PDF model + the deck read the SAME impersonation model, so these
      // agree; the boundary is assertable via detailCount (client detail) vs rollupCount (estate aggregate)).
      impersonation: { scope: model.impersonation.scope, domainCount: model.impersonation.domainCount, armedCount: model.impersonation.armedCount, newCount: model.impersonation.newCount, detailCount: model.impersonation.domains.length, rollupCount: model.impersonation.rollup.length, headline: model.impersonation.headline, empty: model.impersonation.empty },
      // Credential-exposure lifecycle facts (Phase 3.2). Counts only; the boundary is assertable via itemCount
      // (client detail) vs rollupCount (estate aggregate). No secret, no fingerprint ever crosses here.
      credentialExposure: { scope: model.credentialExposure.scope, total: model.credentialExposure.total, provenLive: model.credentialExposure.provenLive, closed: model.credentialExposure.closed, unverified: model.credentialExposure.unverified, validatorAvailable: model.credentialExposure.validatorAvailable, itemCount: model.credentialExposure.items.length, rollupCount: model.credentialExposure.rollup.length, patternCount: model.credentialExposure.patterns.length, headline: model.credentialExposure.headline, empty: model.credentialExposure.empty },
      // Adversary's-eye dossier facts (Phase 3.3). The boundary is assertable via footprint/pathConfidence
      // (client detail) vs rollupCount/patternCount (estate aggregate). No client specifics for the estate.
      dossier: { scope: model.dossier.scope, empty: model.dossier.empty, pathConfidence: model.dossier.path?.confidence ?? null, pathSev: model.dossier.path?.sevLabel ?? null, pathStepCount: model.dossier.path?.steps.length ?? 0, footprintCount: model.dossier.footprint.length, rollupCount: model.dossier.rollup.length, patternCount: model.dossier.sharedPatterns.length, headline: model.dossier.headline },
      // Fleet-immunity facts (Phase 4.1). The boundary is assertable via protectionsCount (client detail) vs
      // circulatingCount/rollupCount (estate aggregate). Abstract classes + counts only; no source client.
      fleetImmunity: { scope: model.fleetImmunity.scope, empty: model.fleetImmunity.empty, circulatingCount: model.fleetImmunity.circulating.length, rollupCount: model.fleetImmunity.rollup.length, protectionsCount: model.fleetImmunity.protections.length, matchedCount: model.fleetImmunity.protections.filter((p) => p.matched).length, coverage: model.fleetImmunity.coverage, headline: model.fleetImmunity.headline },
      // Detection-engineering facts (Phase 4.3). allInert asserts every authored detection is deployed:false;
      // deployedCount MUST be 0 (a report never shows a deployed rule). Ownerless fleet detections.
      detectionEngineering: { scope: model.detectionEngineering.scope, empty: model.detectionEngineering.empty, detectionCount: model.detectionEngineering.detections.length, coverage: model.detectionEngineering.coverage, allInert: model.detectionEngineering.allInert, deployedCount: model.detectionEngineering.detections.filter((d) => d.deployed).length, headline: model.detectionEngineering.headline },
      // Trust Center facts (Phase 5). Relying-party framing; no new rating field. The boundary is assertable
      // via scope (client = one vendor; estate = counts-only portfolio).
      trustCenter: { scope: model.trustCenter.scope, attestationPresent: model.trustCenter.attestationPresent, publicKeyId: model.trustCenter.publicKeyId, relianceVersion: model.trustCenter.relianceVersion, proofsVerifiable: model.trustCenter.proofsVerifiable, proofsValid: model.trustCenter.proofsValid },
      // Supply-chain assurance (Phase 5.3). rung labels verbatim from the ladder; estate carries no link labels
      // (counts-only). The chain-freshness floor is the weakest link.
      supplyChainAssurance: { scope: model.supplyChainAssurance.scope, empty: model.supplyChainAssurance.empty, chainState: model.supplyChainAssurance.chainState, linkCount: model.supplyChainAssurance.linkCount, byState: model.supplyChainAssurance.byState, linkLabelCount: model.supplyChainAssurance.links.length },
      pqcDeadlineClock: pqcClockFact(model.pqcDeadlineClock),
      pqcReadiness: pqcReadinessFact(model.pqcReadiness),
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
      // The exposure graph / prioritized attack paths, so the PDF/deck parity of the
      // CTEM attack-path surface is assertable (empty graph honestly when no path).
      exposure: { empty: model.exposureGraph.empty, paths: model.exposureGraph.paths.map((p) => `${p.sevLabel}:${p.title}`) },
      // The unified findings view (composition), so the PDF/deck parity of the unified surface is assertable.
      unified: { ...model.unifiedView.layerCounts, pathCount: model.unifiedView.pathCount, exploitableCount: model.unifiedView.exploitableCount, provenCount: model.unifiedView.provenCount, exploitableHeadLabel: model.unifiedView.exploitableHeadLabel, quantumStatus: model.unifiedView.quantumStatus, empty: model.unifiedView.empty },
      // Argus remediation intelligence (Part B): the optimized path-collapsing fix set, so the
      // PDF/deck/one-pager parity of the roadmap is assertable (honest empty when no path).
      remediation: { empty: model.remediationPlan.empty, totalPaths: model.remediationPlan.totalPaths, pathsClosed: model.remediationPlan.pathsClosed, items: model.remediationPlan.items.map((it) => `${it.fid ?? it.findingId}:${it.pathsClosed.length}`), summary: model.remediationPlan.summary },
      // Compliance-grade validation evidence packs (Phase 6 composition): the per-framework summary, so
      // the PDF/deck/one-pager parity of the auditor-ready packs is assertable on BOTH profiles.
      compliancePacks: { empty: model.compliancePacks.empty, hasDisclaimer: model.compliancePacks.disclaimer.length > 0, frameworks: model.compliancePacks.frameworks.map((f) => `${f.framework}:${f.evidencedControls}/${f.totalControls}:${f.itemCount}`) },
      // Business-risk financial-exposure overlay (bounded estimate), so the PDF/deck/one-pager parity is
      // assertable on BOTH profiles (an overlay only; it carries no posture score).
      financialExposure: { available: model.financialExposure.available, band: model.financialExposure.band, rangeLabel: model.financialExposure.rangeLabel, expectedLabel: model.financialExposure.expectedLabel, basis: model.financialExposure.basis },
    },
    deck: {
      score: deck.score,
      grade: deck.grade,
      index: deck.index.map((r) => `${r.fid}:${r.sevLabel}`),
      roadmap: deck.roadmap.map((r) => r.fid),
      compliance: compFamilies(deck.compliance),
      operationalTitles: deck.operational.map((o) => o.title),
      impersonation: { scope: deck.impersonation.scope, domainCount: deck.impersonation.domainCount, armedCount: deck.impersonation.armedCount, newCount: deck.impersonation.newCount, detailCount: deck.impersonation.domains.length, rollupCount: deck.impersonation.rollup.length, headline: deck.impersonation.headline, empty: deck.impersonation.empty },
      credentialExposure: { scope: deck.credentialExposure.scope, total: deck.credentialExposure.total, provenLive: deck.credentialExposure.provenLive, closed: deck.credentialExposure.closed, unverified: deck.credentialExposure.unverified, validatorAvailable: deck.credentialExposure.validatorAvailable, itemCount: deck.credentialExposure.items.length, rollupCount: deck.credentialExposure.rollup.length, patternCount: deck.credentialExposure.patterns.length, headline: deck.credentialExposure.headline, empty: deck.credentialExposure.empty },
      dossier: { scope: deck.dossier.scope, empty: deck.dossier.empty, pathConfidence: deck.dossier.path?.confidence ?? null, pathSev: deck.dossier.path?.sevLabel ?? null, pathStepCount: deck.dossier.path?.steps.length ?? 0, footprintCount: deck.dossier.footprint.length, rollupCount: deck.dossier.rollup.length, patternCount: deck.dossier.sharedPatterns.length, headline: deck.dossier.headline },
      fleetImmunity: { scope: deck.fleetImmunity.scope, empty: deck.fleetImmunity.empty, circulatingCount: deck.fleetImmunity.circulating.length, rollupCount: deck.fleetImmunity.rollup.length, protectionsCount: deck.fleetImmunity.protections.length, matchedCount: deck.fleetImmunity.protections.filter((p) => p.matched).length, coverage: deck.fleetImmunity.coverage, headline: deck.fleetImmunity.headline },
      detectionEngineering: { scope: deck.detectionEngineering.scope, empty: deck.detectionEngineering.empty, detectionCount: deck.detectionEngineering.detections.length, coverage: deck.detectionEngineering.coverage, allInert: deck.detectionEngineering.detections.every((d) => d.deployed === false), deployedCount: deck.detectionEngineering.detections.filter((d) => d.deployed).length, headline: deck.detectionEngineering.headline },
      trustCenter: { scope: deck.trustCenter.scope, attestationPresent: deck.trustCenter.attestationPresent, publicKeyId: deck.trustCenter.publicKeyId, relianceVersion: deck.trustCenter.relianceVersion, proofsVerifiable: deck.trustCenter.proofsVerifiable, proofsValid: deck.trustCenter.proofsValid },
      supplyChainAssurance: { scope: deck.supplyChainAssurance.scope, empty: deck.supplyChainAssurance.empty, chainState: deck.supplyChainAssurance.chainState, linkCount: deck.supplyChainAssurance.linkCount, byState: deck.supplyChainAssurance.byState, linkLabelCount: deck.supplyChainAssurance.links.length },
      pqcDeadlineClock: pqcClockFact(deck.pqcDeadlineClock),
      pqcReadiness: pqcReadinessFact(deck.pqcReadiness),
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
      exposure: { empty: deck.exposureGraph.empty, paths: deck.exposureGraph.paths.map((p) => `${p.sevLabel}:${p.title}`) },
      unified: { ...deck.unifiedView.layerCounts, pathCount: deck.unifiedView.pathCount, exploitableCount: deck.unifiedView.exploitableCount, provenCount: deck.unifiedView.provenCount, exploitableHeadLabel: deck.unifiedView.exploitableHeadLabel, quantumStatus: deck.unifiedView.quantumStatus, empty: deck.unifiedView.empty },
      remediation: { empty: deck.remediationPlan.empty, totalPaths: model.remediationPlan.totalPaths, pathsClosed: model.remediationPlan.pathsClosed, items: deck.remediationPlan.items.map((it) => `${it.fid ?? it.title}:${it.pathsClosed}`), summary: deck.remediationPlan.summary },
      compliancePacks: { empty: deck.compliancePacks.empty, hasDisclaimer: deck.compliancePacks.disclaimer.length > 0, frameworks: deck.compliancePacks.frameworks.map((f) => `${f.framework}:${f.evidencedControls}/${f.totalControls}:${f.itemCount}`) },
      financialExposure: { available: deck.financialExposure.available, band: deck.financialExposure.band, rangeLabel: deck.financialExposure.rangeLabel, expectedLabel: deck.financialExposure.expectedLabel, basis: deck.financialExposure.basis },
    },
    // The executive one-pager, derived from the SAME model, as assertable facts so the
    // one-pager-parity check can confirm it renders for every profile, carries the
    // required executive blocks, and is client-boundary-safe (the estate-only signals
    // are null on a client). No estate internals ever appear in a client's facts.
    onepager: {
      scope: onepager.scope,
      verdict: onepager.verdict,
      score: onepager.score,
      grade: onepager.grade,
      trend: onepager.trend.direction,
      coverage: onepager.coverage,
      counts: onepager.counts,
      total: onepager.totalFindings,
      priorities: onepager.priorities.map((p) => `${p.sevLabel}:${p.label}`),
      actions: onepager.nextActions.length,
      remediationSummary: onepager.remediationSummary,
      compliance: onepager.compliance.map((c) => `${c.framework}:${c.status}`),
      compliancePacksLine: onepager.compliancePacksLine,
      financialExposureLine: onepager.financialExposureLine,
      unifiedHeadLine: onepager.unifiedHeadLine,
      quantum: onepager.quantum,
      pqcDeadlineClockLine: onepager.pqcDeadlineClockLine,
      pqcReadinessLine: onepager.pqcReadinessLine,
      // Estate-only signals: null on a client. The parity check asserts the boundary.
      operationalLine: onepager.operationalLine,
      impersonationLine: onepager.impersonationLine,
      credentialExposureLine: onepager.credentialExposureLine,
      dossierLine: onepager.dossierLine,
      fleetLine: onepager.fleetLine,
      clientsAtRisk: onepager.clientsAtRisk ? onepager.clientsAtRisk.map((c) => `${c.sevLabel}:${c.name}:${c.openCount}`) : null,
      estateInfraLine: onepager.estateInfraLine,
    },
  };
  return new Response(JSON.stringify(facts), { headers: { "content-type": "application/json", "cache-control": "no-store" } });
}
