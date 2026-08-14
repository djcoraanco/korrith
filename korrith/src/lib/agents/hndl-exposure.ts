import type { AssetType, AssetEdgeSource } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { cryptoInventoryForScope } from "@/lib/agents/crypto-inventory";
import { PQC_DEADLINE_CITATIONS } from "@/lib/agents/pqc-deadline";
import { edgeIsCandidate } from "@/lib/exposure-graph";

/*
 * Harvest-now-decrypt-later (HNDL) exposure, FORWARD-DATED. This EXTENDS the live crypto inventory, the
 * quantum-readiness readout and the cited PQC deadline overlay; it does not rebuild them. It composes
 * the REAL signals into a forward date: a quantum-vulnerable channel (from the live crypto inventory),
 * long-lived sensitive data reachable through it (a crown-jewel site with an operator-stated lifetime),
 * and the cited algorithm-break window (NIST IR 8547 / CNSA 2.0), to say "this flow is exposed by
 * roughly year X", not a vague "you have quantum risk".
 *
 * THE LINE (ANTI-FUD, load-bearing):
 *   - REAL SIGNALS ONLY: a flow is forward-dated ONLY where a real quantum-vulnerable channel (the live
 *     inventory) reaches real long-lived sensitive data (a crown jewel with a stated lifetime). Nothing
 *     is invented.
 *   - THE DATE CARRIES ITS ASSUMPTIONS AND AN UNCERTAINTY BAND, never false precision: the exposure is a
 *     WINDOW (the cited deprecate/disallow years), never a single year, and the assumptions (the cited
 *     break window, the operator-stated lifetime, the classical channel) are stated.
 *   - HONEST-EMPTY where no long-lived sensitive data is reachable through a vulnerable channel (no
 *     manufactured scare); honest-unavailable where the channel state or the lifetime cannot be read.
 *   - ASSESSMENT, NOT A VALIDATED BREAK: it is a reachability + timeline assessment, never a proof that
 *     the crypto is broken. It moves no score.
 *   - BOTH PROFILES: a client's forward-dated flows; an estate portfolio ranking which clients carry the
 *     soonest or most exposure by counts, leaking no single client's crypto detail.
 */

// The cited algorithm-break WINDOW from the published PQC deadlines (NIST IR 8547 / CNSA 2.0): harvested
// classical traffic becomes decryptable as RSA/ECC is deprecated (2030) then disallowed (2035). The two
// years are the uncertainty band; the forward date is always the window, never a single false-precise year.
const DEPRECATE = PQC_DEADLINE_CITATIONS.find((c) => c.id === "nist-8547-deprecate")!;
const DISALLOW = PQC_DEADLINE_CITATIONS.find((c) => c.id === "nist-8547-disallow")!;
const BREAK_LOW_YEAR = Number(DEPRECATE.date.slice(0, 4)); // 2030
const BREAK_HIGH_YEAR = Number(DISALLOW.date.slice(0, 4)); // 2035
export const HNDL_CITATION = `${DEPRECATE.source}: ${DEPRECATE.label}; ${DISALLOW.label}`;

export type HndlFlowState =
  | "exposed" // a vulnerable channel reaches long-lived sensitive data that is still sensitive in the break window
  | "not-long-lived" // a vulnerable channel, but the data is no longer sensitive by the break window (honest-empty, no scare)
  | "channel-not-vulnerable" // the channel is assessed and not quantum-vulnerable (no HNDL exposure)
  | "channel-unknown" // the channel could not be assessed (honest-unavailable, never assumed clean or exposed)
  | "lifetime-unknown"; // a vulnerable channel reaches the data, but the lifetime is not stated (cannot forward-date)

export type HndlFlow = {
  siteId: string;
  domain: string;
  dataSensitivityYears: number | null;
  channelQuantumExposed: boolean | null;
  channelDetail: string;
  state: HndlFlowState;
  harvestYear: number | null;
  dataSensitiveUntilYear: number | null;
  exposureWindow: { fromYear: number; toYear: number } | null; // the forward date as a WINDOW, never a single year
  assumptions: string[];
  citation: string;
  rationale: string;
};

// The honest basis of a non-website asset flow's reachability. An operator-declared edge is a CANDIDATE
// data-flow (asserted, not verified); an evidence-observed edge is a stronger OBSERVED data-flow. The grade
// is always shown and never inflated.
export type HndlEdgeGrade = "candidate" | "observed";

// A forward-dated HNDL flow for a NON-WEBSITE crown-jewel AssetRecord, composed ONLY where a grounded edge
// reaches a target with a REAL, assessed quantum-vulnerable channel (today a Site with classical TLS). It
// carries the same forward date (the cited break WINDOW) and assumptions as a website flow, PLUS the edge
// grade and the basis of its reachability. No edge, or an edge to a target with no assessed vulnerable
// channel, produces NO asset flow (honest-empty, never a fabricated reachability or channel).
export type HndlAssetFlow = {
  assetId: string;
  assetName: string;
  assetType: AssetType;
  dataSensitivityYears: number | null;
  edgeGrade: HndlEdgeGrade; // candidate (operator-declared) | observed (evidence-observed); never inflated
  edgeSource: AssetEdgeSource;
  edgeRelation: string;
  reachedSiteId: string;
  reachedDomain: string; // the target Site's domain whose assessed channel is reached through the edge
  channelQuantumExposed: boolean | null;
  channelDetail: string;
  state: HndlFlowState;
  harvestYear: number | null;
  dataSensitiveUntilYear: number | null;
  exposureWindow: { fromYear: number; toYear: number } | null; // the forward date as a WINDOW, never a single year
  assumptions: string[];
  citation: string;
  rationale: string;
};

export type HndlExposure = {
  scopeLabel: string;
  flows: HndlFlow[];
  exposedCount: number;
  // Phase C2a, ADDITIVE: forward-dated flows for non-website crown-jewel assets reached through a grounded
  // edge to a real assessed vulnerable channel. The website `flows`/`exposedCount` above are byte-identical
  // to before; these are a separate, additive field.
  assetFlows: HndlAssetFlow[];
  assetExposedCount: number;
  assessment: true; // reachability + timeline assessment, never a validated break
  empty: boolean; // honest-empty: no long-lived sensitive data reachable through a vulnerable channel
};

const norm = (d: string) => d.split(":")[0].trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");

// The forward-dated HNDL exposure for a scope. Composes the live crypto inventory's per-domain quantum
// exposure with the scope's crown-jewel sites and their operator-stated data-sensitivity lifetime.
// Read-only; moves no score.
export async function hndlForScope(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<HndlExposure> {
  const now = opts.now ?? new Date();
  const year = now.getFullYear();
  const scopeLabel = scope.kind === "client" ? scope.clientName : "estate";

  // The live crypto inventory: per-domain quantum exposure (the channel signal). No rebuild.
  const inv = await cryptoInventoryForScope(orgId, scope, { now });
  const channelByDomain = new Map<string, { exposed: boolean; detail: string }>();
  for (const t of inv.transport) channelByDomain.set(norm(t.domain), { exposed: t.quantumExposed, detail: `${t.tlsVersion}, ${t.keyExchange} key exchange` });
  for (const c of inv.certificates) {
    const d = norm(c.domain);
    if (!channelByDomain.has(d)) channelByDomain.set(d, { exposed: /pre-quantum/i.test(c.quantumRelevance), detail: c.quantumRelevance });
  }

  // PHASE E: the crown-jewel WEBSITE assets in scope (the long-lived sensitive data). The AssetRecord is
  // the source of truth for crownJewel + data-sensitivity; the linked Site is a thin join, kept ONLY to
  // supply the website's domain (its real representation). A stale Site.crownJewel is ignored: only a
  // website AssetRecord marked crown-jewel produces a flow, and its lifetime comes from the AssetRecord.
  const cjWebsiteAssets = await prisma.assetRecord.findMany({
    where: { orgId, type: "website", crownJewel: true, sourceSiteId: { not: null }, ...(scope.kind === "client" ? { clientId: scope.clientId } : {}) },
    select: { sourceSiteId: true, dataSensitivityYears: true },
    orderBy: { sourceSiteId: "asc" },
  });
  const cjSiteIds = cjWebsiteAssets.map((a) => a.sourceSiteId as string);
  const siteById = new Map(
    (cjSiteIds.length ? await prisma.site.findMany({ where: { orgId, id: { in: cjSiteIds } }, include: { domain: true } }) : []).map((s) => [s.id, s])
  );

  const flows: HndlFlow[] = [];
  for (const asset of cjWebsiteAssets) {
    const s = siteById.get(asset.sourceSiteId as string);
    if (!s?.domain?.name) continue;
    const domain = norm(s.domain.name);
    const channel = channelByDomain.get(domain) ?? null;
    const lifetime = asset.dataSensitivityYears;
    const base = { siteId: s.id, domain, dataSensitivityYears: lifetime, channelQuantumExposed: channel ? channel.exposed : null, channelDetail: channel?.detail ?? "no recorded TLS signal for this domain", harvestYear: null as number | null, dataSensitiveUntilYear: null as number | null, exposureWindow: null as { fromYear: number; toYear: number } | null, citation: HNDL_CITATION };

    if (!channel) {
      flows.push({ ...base, state: "channel-unknown", assumptions: [], rationale: "the channel's crypto could not be assessed (no recorded TLS signal), so HNDL exposure is honest-unavailable for this flow, never assumed exposed or clean" });
      continue;
    }
    if (!channel.exposed) {
      flows.push({ ...base, state: "channel-not-vulnerable", assumptions: [], rationale: `the channel is assessed and not quantum-vulnerable (${channel.detail}), so harvested traffic is not HNDL-exposed` });
      continue;
    }
    // A quantum-vulnerable channel. Need the data lifetime to forward-date.
    if (lifetime == null) {
      flows.push({ ...base, state: "lifetime-unknown", assumptions: [], rationale: "a quantum-vulnerable channel reaches this crown jewel, but the data-sensitivity lifetime is not stated, so the time-to-exposure cannot be forward-dated (honest-unavailable, never a fabricated date)" });
      continue;
    }
    const sensitiveUntil = year + lifetime;
    if (sensitiveUntil < BREAK_LOW_YEAR) {
      // The data stops being sensitive before the crypto can be broken: no HNDL exposure (no scare).
      flows.push({ ...base, state: "not-long-lived", harvestYear: year, dataSensitiveUntilYear: sensitiveUntil, assumptions: [], rationale: `the data is sensitive only until roughly ${sensitiveUntil}, before the cited break window opens (${BREAK_LOW_YEAR}), so harvested traffic is not HNDL-exposed` });
      continue;
    }
    flows.push({
      ...base,
      state: "exposed",
      harvestYear: year,
      dataSensitiveUntilYear: sensitiveUntil,
      exposureWindow: { fromYear: BREAK_LOW_YEAR, toYear: BREAK_HIGH_YEAR },
      assumptions: [
        `the channel is classical / quantum-vulnerable per the live crypto inventory (${channel.detail})`,
        `harvested-now traffic becomes decryptable as RSA/ECC is deprecated (${BREAK_LOW_YEAR}) then disallowed (${BREAK_HIGH_YEAR}) per ${HNDL_CITATION}; the two years are the uncertainty band, not a precise break date`,
        `the operator states this data stays sensitive for ${lifetime} year${lifetime === 1 ? "" : "s"} (sensitive until roughly ${sensitiveUntil}), which extends into the break window`,
        "this is a reachability and timeline ASSESSMENT, not a validated cryptographic break",
      ],
      rationale: `harvested-now traffic on this quantum-vulnerable channel reaches crown-jewel data that stays sensitive until roughly ${sensitiveUntil}, so it is exposed once the classical crypto can be broken: roughly ${BREAK_LOW_YEAR} to ${BREAK_HIGH_YEAR}`,
    });
  }

  const exposedCount = flows.filter((f) => f.state === "exposed").length;

  // ===== Phase C2a: non-website crown-jewel asset flows over the grounded C1 edges (ADDITIVE) =====
  // A non-website crown-jewel AssetRecord composes a forward-dated flow ONLY where a grounded edge reaches
  // a Site with a REAL, assessed quantum-vulnerable channel. No edge, or an edge to a target with no
  // assessed vulnerable channel, produces NO flow (honest-empty). The website composition above is
  // untouched. This reuses the SAME break window, the SAME lifetime logic, and the SAME crypto inventory.
  const assetFlows = await composeAssetFlows(orgId, scope, year, channelByDomain);
  const assetExposedCount = assetFlows.filter((f) => f.state === "exposed").length;

  return { scopeLabel, flows, exposedCount, assetFlows, assetExposedCount, assessment: true, empty: exposedCount === 0 && assetExposedCount === 0 };
}

// Compose the non-website crown-jewel asset flows. Real-channel-only and isolated=honest-empty: a flow is
// emitted ONLY for a crown-jewel non-website asset whose grounded edge reaches a Site with an ASSESSED,
// quantum-vulnerable channel; the lifetime then forward-dates it exactly as a website flow. Reuses the
// channelByDomain map already built from the live crypto inventory (no rebuild). Read-only; moves no score.
async function composeAssetFlows(
  orgId: string,
  scope: ActiveScope,
  year: number,
  channelByDomain: Map<string, { exposed: boolean; detail: string }>
): Promise<HndlAssetFlow[]> {
  // The crown-jewel NON-WEBSITE assets in scope (a website asset is its Site and is handled above).
  const assets = await prisma.assetRecord.findMany({
    where: { orgId, crownJewel: true, type: { not: "website" }, ...(scope.kind === "client" ? { clientId: scope.clientId } : {}) },
    select: { id: true, name: true, type: true, dataSensitivityYears: true },
  });
  if (assets.length === 0) return [];

  // Their grounded edges that reach a Site (asset -> website Site): only a Site carries an assessed TLS
  // channel today. An asset -> asset edge reaches no channel, so it composes no flow (honest, never assumed).
  const edges = await prisma.assetEdge.findMany({
    where: { orgId, fromAssetId: { in: assets.map((a) => a.id) }, toSiteId: { not: null } },
    include: { toSite: { select: { domain: { select: { name: true } } } } },
  });

  const assetById = new Map(assets.map((a) => [a.id, a]));
  const out: HndlAssetFlow[] = [];
  for (const e of edges) {
    const asset = assetById.get(e.fromAssetId);
    if (!asset || !e.toSiteId) continue;
    const domainName = e.toSite?.domain?.name;
    if (!domainName) continue; // the reached Site has no domain, so no assessed channel to compose
    const domain = norm(domainName);
    const channel = channelByDomain.get(domain) ?? null;
    // REAL CHANNEL ONLY: no assessed channel, or an assessed-but-not-vulnerable channel, produces NO flow
    // (honest-empty). We never fabricate or assume a channel for an asset edge.
    if (!channel || !channel.exposed) continue;

    const grade: HndlEdgeGrade = edgeIsCandidate(e.source) ? "candidate" : "observed";
    const basis =
      grade === "candidate"
        ? `reachability is based on an operator-declared relationship ("${e.relation}") to ${domain}: a CANDIDATE data-flow, asserted by the operator, not a verified data-flow`
        : `reachability is based on an evidence-observed relationship ("${e.relation}") to ${domain}: an OBSERVED data-flow`;
    const lifetime = asset.dataSensitivityYears;
    const base = {
      assetId: asset.id,
      assetName: asset.name,
      assetType: asset.type,
      dataSensitivityYears: lifetime,
      edgeGrade: grade,
      edgeSource: e.source,
      edgeRelation: e.relation,
      reachedSiteId: e.toSiteId,
      reachedDomain: domain,
      channelQuantumExposed: channel.exposed,
      channelDetail: channel.detail,
      harvestYear: null as number | null,
      dataSensitiveUntilYear: null as number | null,
      exposureWindow: null as { fromYear: number; toYear: number } | null,
      citation: HNDL_CITATION,
    };

    if (lifetime == null) {
      out.push({ ...base, state: "lifetime-unknown", assumptions: [], rationale: `a quantum-vulnerable channel is reachable from this crown-jewel asset, but its data-sensitivity lifetime is not stated, so the time-to-exposure cannot be forward-dated (honest-unavailable, never a fabricated date); ${basis}` });
      continue;
    }
    const sensitiveUntil = year + lifetime;
    if (sensitiveUntil < BREAK_LOW_YEAR) {
      out.push({ ...base, state: "not-long-lived", harvestYear: year, dataSensitiveUntilYear: sensitiveUntil, assumptions: [], rationale: `the data is sensitive only until roughly ${sensitiveUntil}, before the cited break window opens (${BREAK_LOW_YEAR}), so harvested traffic is not HNDL-exposed; ${basis}` });
      continue;
    }
    out.push({
      ...base,
      state: "exposed",
      harvestYear: year,
      dataSensitiveUntilYear: sensitiveUntil,
      exposureWindow: { fromYear: BREAK_LOW_YEAR, toYear: BREAK_HIGH_YEAR },
      assumptions: [
        `the channel reached is classical / quantum-vulnerable per the live crypto inventory (${channel.detail})`,
        `${basis} (edge grade: ${grade})`,
        `harvested-now traffic becomes decryptable as RSA/ECC is deprecated (${BREAK_LOW_YEAR}) then disallowed (${BREAK_HIGH_YEAR}) per ${HNDL_CITATION}; the two years are the uncertainty band, not a precise break date`,
        `the operator states this data stays sensitive for ${lifetime} year${lifetime === 1 ? "" : "s"} (sensitive until roughly ${sensitiveUntil}), which extends into the break window`,
        "this is a reachability and timeline ASSESSMENT, not a validated cryptographic break",
      ],
      rationale: `harvested-now traffic on the quantum-vulnerable channel reachable from this crown-jewel asset reaches data that stays sensitive until roughly ${sensitiveUntil}, so it is exposed once the classical crypto can be broken: roughly ${BREAK_LOW_YEAR} to ${BREAK_HIGH_YEAR}; ${basis}`,
    });
  }
  // Deterministic order: exposed first, then by asset name, then by reached domain.
  out.sort((a, b) => (a.state === "exposed" ? 0 : 1) - (b.state === "exposed" ? 0 : 1) || a.assetName.localeCompare(b.assetName) || a.reachedDomain.localeCompare(b.reachedDomain));
  return out;
}

export type HndlPortfolioRow = { clientCount: number; clientsWithExposure: number; totalExposedFlows: number; byBucket: Record<string, number>; soonestExposureWindow: { fromYear: number; toYear: number } | null };

// The estate HNDL portfolio: how many clients carry exposure and the distribution, COUNTS ONLY. It
// leaks no single client's crypto detail (no domain, no algorithm, no certificate). The soonest exposure
// window is the cited break window where any client is exposed. Read-only; moves no score.
export async function hndlPortfolio(orgId: string, opts: { now?: Date } = {}): Promise<HndlPortfolioRow> {
  const now = opts.now ?? new Date();
  const clients = await prisma.client.findMany({ where: { orgId, status: "active" }, select: { id: true, name: true } });
  const byBucket: Record<string, number> = { "0": 0, "1-2": 0, "3+": 0 };
  let clientsWithExposure = 0;
  let totalExposedFlows = 0;
  let anyExposed = false;
  for (const c of clients) {
    const ex = await hndlForScope(orgId, { kind: "client", clientId: c.id, clientName: c.name }, { now });
    // Count website AND non-website (asset) forward-dated exposures, counts only (no client detail leaks).
    const n = ex.exposedCount + ex.assetExposedCount;
    totalExposedFlows += n;
    if (n > 0) { clientsWithExposure++; anyExposed = true; }
    const bucket = n === 0 ? "0" : n <= 2 ? "1-2" : "3+";
    byBucket[bucket] += 1;
  }
  return { clientCount: clients.length, clientsWithExposure, totalExposedFlows, byBucket, soonestExposureWindow: anyExposed ? { fromYear: BREAK_LOW_YEAR, toYear: BREAK_HIGH_YEAR } : null };
}
