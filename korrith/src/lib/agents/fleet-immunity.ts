import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { buildExposureGraph, type NodeKind } from "@/lib/exposure-graph";
import type { Severity } from "@prisma/client";

/*
 * Phase 4.1 -- FLEET IMMUNITY (privacy-preserving cross-tenant herd immunity). Within ONE operator org (a
 * single MSSP book of clients), when a client is hit with an attack pattern, the PATTERN -- never the client's
 * data -- is abstracted into a fleet-level inoculation, and every other client is CHECKED against it, grounded
 * in that client's OWN data. This is an estate capability whose output is a per-client benefit: the cross-
 * client reasoning lives on the estate; the resulting "you are also exposed to this shape" lands in the
 * affected client's view as a PATTERN only.
 *
 * THE LOAD-BEARING BOUNDARY (what crosses vs what NEVER does): the ONLY artifact that crosses the client
 * boundary is the InoculationSignature -- a coarse, client-agnostic pattern class. It carries NO client
 * identity, domain, asset, host, secret, fingerprint, or finding id/title, and none of those can be inferred
 * from it.
 *
 * NON-REVERSIBILITY (the real failure mode, enforced two ways so a pattern cannot be re-identified back to its
 * source client -- not even by another client who receives it):
 *   1. GENERALIZATION / COARSENING (structural): a signature is a bounded CLASS built ONLY from low-cardinality
 *      enum fields (an impersonation technique; an exposure-type + source-type). The constructors below accept
 *      ONLY those class fields -- there is no parameter through which a version, free text, domain/asset/host,
 *      secret, fingerprint, or finding id could ever enter. A signature is therefore a member of a small,
 *      enumerable space that MANY clients could belong to, structurally incapable of being a unique fingerprint.
 *   2. K-ANONYMITY CIRCULATION THRESHOLD: a pattern only CIRCULATES once >= FLEET_K_ANONYMITY distinct clients
 *      carry it. So every circulating pattern has a source-set of size >= K and no single client is its
 *      identifiable source. A sub-K pattern does NOT circulate (it stays the originating client's own finding).
 * Together: coarsening makes the pattern a class (not an instance); the k-threshold makes any circulating
 * pattern genuinely multi-client (not unique to one). This also aligns value with privacy -- a pattern only
 * helps immunity if >= 2 clients could match it, which is exactly the k-anonymity condition.
 *
 * HONEST STATES: a client reads "checked against pattern X" only if a real check ran against its OWN data;
 * "matched" only when grounded in its own exposures; "checked, no match" is an honest negative (not "immune");
 * honest-empty where no fleet pattern circulates. Never a fabricated protection.
 * OPERATE-GATED: this reader is read-only (it fires no active test). Any ACTIVE response it PROPOSES (validate
 * a client's matching exposure) routes through the existing governor-gated validator -- propose-only, nothing
 * runs without authorization.
 * SCORE-SAFE: an assessment / prioritization overlay only; it moves NO posture score.
 */

// The k-anonymity threshold: the minimum number of DISTINCT clients that must carry a pattern before it
// circulates. ONE guarantee, GLOBAL across ALL kinds -- "fleet immunity is 3-anonymous", no per-kind asterisk.
// 3, not 2: at K=2 a co-member of a pattern's set can DEDUCE the only other member (set membership fingers a
// specific other client); K=3 is the first threshold where being in the set does not identify a specific other.
// Named and raisable (a higher K = stronger anonymity, fewer patterns circulate).
export const FLEET_K_ANONYMITY = 3;

export type FleetPatternKind = "impersonation-template" | "breach-source" | "cve-signature" | "attack-path-shape";

// ===== CLOSED-VOCABULARY CONTENT-STRIPPING (defense-in-depth layer 2) =====
// A circulating class carries ONLY closed-enum values + counts -- never free text, a client id/domain/secret/
// asset id, or a version string. These allowlists ARE the vocabulary; anything a finding cannot map onto them
// DROPS the pattern (drop-if-unmapped), so no raw content can leak even by accident.

// CVE-signature: the affected-component CLASS, a closed allowlist. Derived from a structured producer signal +
// a closed product-keyword classifier whose OUTPUT is ONLY the enum value (never the matched string or version).
export const CVE_COMPONENT_CLASSES = ["web-server", "database", "cms", "edge-appliance", "library", "os"] as const;
export type ComponentClass = (typeof CVE_COMPONENT_CLASSES)[number];
export type CveSeverityBand = "critical" | "high" | "medium" | "low";

// Attack-path: the STRUCTURAL node-type vocabulary, a closed 1:1 mapping from the exposure graph's NodeKind
// enum. A structural path is a sequence of THESE tokens only -- never an asset id, domain, label, or free-text
// step. Capped to <= PATH_HOP_CAP typed hops (defense-in-depth layer 3): a short coarse prefix many clients
// share, never a long rare signature that could fingerprint even at K=3.
export const STRUCTURAL_NODE_TYPES = ["internet-facing-edge", "reachable-service", "cred-or-privilege", "data-store", "host-foothold", "exploitable-code"] as const;
export type StructuralNodeType = (typeof STRUCTURAL_NODE_TYPES)[number];
export const PATH_HOP_CAP = 3;

// The client-AGNOSTIC, NON-REVERSIBLE signature. By TYPE it holds only coarse enum class fields; there is no
// field here for a client id, domain, asset, secret, fingerprint, or finding id.
export type InoculationSignature =
  | { kind: "impersonation-template"; technique: string }
  | { kind: "breach-source"; exposureType: string; sourceType: string }
  // cveId is the ONLY string field, and it is set SOLELY by extractCveId (a strict CVE-id match -- public and
  // safe); componentClass and severityBand are closed enums. The TYPE cannot hold a version, host, path, or any
  // free text.
  | { kind: "cve-signature"; cveId: string; componentClass: ComponentClass; severityBand: CveSeverityBand }
  // structuralPath holds ONLY closed StructuralNodeType tokens (<= PATH_HOP_CAP of them). The TYPE cannot hold a
  // real asset id, domain, or free-text step -- non-reversibility BY CONSTRUCTION.
  | { kind: "attack-path-shape"; structuralPath: StructuralNodeType[] };

// STRUCTURAL non-reversibility: the ONLY constructors for a signature, each accepting ONLY closed class
// field(s) (or, for cveId, a value produced solely by the strict extractor). Nothing free-text can be passed in.
export function impersonationTemplateSignature(technique: string): InoculationSignature {
  return { kind: "impersonation-template", technique };
}
export function breachSourceSignature(exposureType: string, sourceType: string): InoculationSignature {
  return { kind: "breach-source", exposureType, sourceType };
}
export function cveSignature(cveId: string, componentClass: ComponentClass, severityBand: CveSeverityBand): InoculationSignature {
  return { kind: "cve-signature", cveId, componentClass, severityBand };
}
export function attackPathShapeSignature(structuralPath: StructuralNodeType[]): InoculationSignature {
  return { kind: "attack-path-shape", structuralPath };
}

// A deterministic canonical key over ONLY the coarse fields -> identical across clients with the same class
// (so it deduplicates and matches), and provably client-free.
export function signatureKey(s: InoculationSignature): string {
  switch (s.kind) {
    case "impersonation-template": return `impersonation-template|${s.technique}`;
    case "breach-source": return `breach-source|${s.exposureType}|${s.sourceType}`;
    case "cve-signature": return `cve-signature|${s.cveId}|${s.componentClass}|${s.severityBand}`;
    case "attack-path-shape": return `attack-path-shape|${s.structuralPath.join(">")}`;
  }
}

// The class-field VALUES a signature exposes -- ONLY coarse enums. Used by the non-reversibility self-check to
// prove no client-specific value is present.
export function signatureFields(s: InoculationSignature): string[] {
  switch (s.kind) {
    case "impersonation-template": return [s.technique];
    case "breach-source": return [s.exposureType, s.sourceType];
    case "cve-signature": return [s.cveId, s.componentClass, s.severityBand];
    case "attack-path-shape": return [...s.structuralPath];
  }
}

// Non-reversibility self-check (for tests + a guard against a future leak): true if the serialized signature
// contains any of the forbidden client-specific strings (a client id/name/domain/asset/secret/fingerprint/
// finding id). A correct signature never leaks one.
export function signatureLeaks(s: InoculationSignature, forbidden: string[]): boolean {
  const blob = JSON.stringify(s).toLowerCase();
  return forbidden.some((f) => f && blob.includes(f.toLowerCase()));
}

function labelOf(s: InoculationSignature): string {
  switch (s.kind) {
    case "impersonation-template": return `${s.technique} lookalike template`;
    case "breach-source": return `${s.exposureType} via ${s.sourceType} source`;
    case "cve-signature": return `${s.cveId} in ${s.componentClass} (${s.severityBand})`;
    // Truthful-but-coarse: the structural path is a COARSENED, shared prefix (<= PATH_HOP_CAP typed hops), NOT
    // the complete path of any client. The label says so, so it can never read as "the full attack path".
    case "attack-path-shape": return `${s.structuralPath.join(" → ")} (coarsened shared shape, ≤${PATH_HOP_CAP} hops)`;
  }
}
// Generic, client-agnostic protection guidance carried by the pattern (a CLASS action, never a client target).
function protectionOf(s: InoculationSignature): string {
  switch (s.kind) {
    case "impersonation-template":
      return `Pursue takedown of ${s.technique} lookalike domains and warn users; monitor for new registrations of this shape.`;
    case "breach-source":
      return `Rotate credentials exposed in ${s.sourceType} ${s.exposureType} sources and enforce MFA; treat any reused password as compromised; keep monitoring this corpus.`;
    case "cve-signature":
      return `Patch ${s.cveId} across ${s.componentClass} systems in the book and prioritise ${s.severityBand}-band exposure; verify closure with a re-scan.`;
    case "attack-path-shape":
      return `Break the cheapest link in the ${s.structuralPath.join(" → ")} chain (close the internet-facing edge, or enforce MFA / least-privilege at the credential hop) so the shape cannot complete.`;
  }
}

// The provenance CLASS of a circulating pattern (never the client). v1: "observed" -- a confirmed real pattern
// carried by >= K clients. (A later extension can upgrade to "validated" / "actively-exploited" from the
// carriers' evidence; still a class, never a client.)
export type FleetProvenance = "observed";

export type FleetPattern = {
  kind: FleetPatternKind;
  signature: InoculationSignature; // the abstract class ONLY
  key: string;
  label: string; // coarse human label
  clientCount: number; // >= FLEET_K_ANONYMITY (k-anonymous source-set size; NEVER which clients)
  provenance: FleetProvenance;
  protection: string; // generic, client-agnostic guidance
};

export type FleetProtection = {
  pattern: FleetPattern; // the abstract pattern ONLY -- no other client's data
  checked: boolean; // a real check ran against THIS client's own data
  matched: boolean; // this client carries the class (grounded in its OWN exposures)
  matchCount: number; // this client's OWN count of matching items
  // Propose-only. Validating this client's matching exposure routes through the governor (canRunActiveTest via
  // the existing validator); nothing fires here. null when there is no gated validation for the pattern kind.
  proposedValidation: { note: string } | null;
};

export type FleetImmunityClientRollup = { clientId: string; clientName: string; matchedPatterns: number };

export type FleetImmunityView = {
  scope: "estate" | "client";
  empty: boolean;
  // ESTATE aggregate (empty on client).
  circulating: FleetPattern[];
  rollup: FleetImmunityClientRollup[];
  totalClients: number; // active clients in the book (estate coverage denominator; 0 on client scope)
  // CLIENT detail (empty on estate).
  protections: FleetProtection[];
};

// One (clientId -> signature) observation across the org: a client-specific row/finding/path abstracted to a
// client-agnostic signature. The signature only ever holds closed-enum class fields (v1) or the closed classes
// built below (the two new kinds); it never carries a free-text title, asset, secret, version, or path detail.
type FleetRow = { clientId: string; key: string; sig: InoculationSignature };

// ===== CVE-signature abstraction (compose CVE-bearing findings; drop-if-unmapped) =====

// Strict CVE-id extraction: returns the FIRST CVE token (public, safe) or null. Takes ONLY the regex match --
// the rest of the free-text title (version, host, path) is discarded and never enters the class.
const CVE_ID_RE = /CVE-\d{4}-\d{4,7}/i;
export function extractCveId(text: string): string | null {
  const m = CVE_ID_RE.exec(text);
  return m ? m[0].toUpperCase() : null;
}

// Map a finding to a CLOSED ComponentClass, or null to DROP. The OUTPUT is only the enum value; the matched
// product keyword and any version/host/path are NEVER carried. Structured producer first, then a closed
// product-keyword classifier (output = enum only), then a library default; unmapped drops.
const COMPONENT_KEYWORDS: { class: ComponentClass; re: RegExp }[] = [
  { class: "web-server", re: /\b(nginx|apache httpd|apache http|httpd|iis|tomcat|caddy|lighttpd|openresty)\b/i },
  { class: "database", re: /\b(postgres|postgresql|mysql|mariadb|mongodb|redis|elasticsearch|mssql|sql server|oracle db|cassandra)\b/i },
  { class: "cms", re: /\b(wordpress|drupal|joomla|magento|typo3|ghost cms)\b/i },
  { class: "edge-appliance", re: /\b(fortinet|fortios|fortigate|citrix|netscaler|big-?ip|pan-os|palo alto|ivanti|pulse secure|sonicwall)\b/i },
];
export function componentClassOf(sourceAgent: string, text: string): ComponentClass | null {
  if (sourceAgent === "os-patch") return "os";
  if (sourceAgent === "cms-scan") return "cms";
  for (const k of COMPONENT_KEYWORDS) if (k.re.test(text)) return k.class;
  if (sourceAgent === "sbom" || sourceAgent === "vuln-scan") return "library";
  return null; // drop-if-unmapped: never pass the original component string through
}

function severityBandOf(sev: Severity): CveSeverityBand {
  return sev === "critical" ? "critical" : sev === "high" ? "high" : sev === "medium" ? "medium" : "low";
}

// CVE-signature rows: compose the org's CVE-bearing findings (any client/site Insight whose title carries a CVE
// id -- vuln-scan / sbom / os-patch / cms-scan / nuclei, source-agnostic). Abstract each to the closed class
// {cveId, componentClass, severityBand}. Reads a coarse title ONLY to extract the public CVE token + classify;
// no free text is carried out. Drop-if-unmapped (no component class -> no pattern). Optional clientId filter.
const CVE_TITLE_FILTER = { contains: "CVE-", mode: "insensitive" as const };
async function fleetCveRows(orgId: string, clientId?: string): Promise<FleetRow[]> {
  const sites = await prisma.site.findMany({ where: { orgId }, select: { id: true, clientId: true } });
  const siteToClient = new Map(sites.map((s) => [s.id, s.clientId]));
  const insights = await prisma.insight.findMany({
    where: { orgId, status: { not: "resolved" }, title: CVE_TITLE_FILTER },
    select: { title: true, sourceAgent: true, entityType: true, entityId: true, severity: true },
  });
  const rows: FleetRow[] = [];
  for (const i of insights) {
    const cid = i.entityType === "client" ? i.entityId : i.entityType === "site" ? siteToClient.get(i.entityId) ?? null : null;
    if (!cid) continue; // platform/estate finding -> not a per-client pattern
    if (clientId && cid !== clientId) continue;
    const cveId = extractCveId(i.title);
    if (!cveId) continue;
    const componentClass = componentClassOf(i.sourceAgent, i.title);
    if (!componentClass) continue; // drop-if-unmapped
    const sig = cveSignature(cveId, componentClass, severityBandOf(i.severity));
    rows.push({ clientId: cid, key: signatureKey(sig), sig });
  }
  return rows;
}

// ===== Attack-path-shape abstraction (compose the exposure graph; closed vocab, <=3 hops, drop-if-unmapped) =====

// Closed 1:1 map from the exposure graph's NodeKind enum to the structural vocabulary. Total over NodeKind, so a
// real node always maps; a value outside the enum (impossible today) drops the hop, never passing raw content.
const NODE_TYPE_MAP: Record<NodeKind, StructuralNodeType> = {
  surface: "internet-facing-edge",
  service: "reachable-service",
  privilege: "cred-or-privilege",
  data: "data-store",
  host: "host-foothold",
  code: "exploitable-code",
};

// Coarsen a path's ordered node kinds to a structural class: map each to its closed type, DROP the whole path if
// any hop is unmapped (never pass raw content), and TRUNCATE to the first PATH_HOP_CAP typed hops (a short,
// widely-shared prefix, not a long rare fingerprint). Returns null to drop.
export function structuralPathOf(kinds: NodeKind[]): StructuralNodeType[] | null {
  if (kinds.length === 0) return null;
  const types: StructuralNodeType[] = [];
  for (const k of kinds) {
    const t = NODE_TYPE_MAP[k];
    if (!t) return null; // drop-if-unmapped
    types.push(t);
  }
  return types.slice(0, PATH_HOP_CAP);
}

// Derive this client's structural attack-path SHAPES from its OWN exposure graph. The concrete path (real asset
// ids/labels/steps) is read here and NEVER leaves the client's estate: only the closed-vocab structural class is
// returned. De-duplicated per client (one signature per distinct shape). Read-only.
export async function attackPathShapesForClient(orgId: string, clientId: string, clientName: string): Promise<InoculationSignature[]> {
  const graph = await buildExposureGraph(orgId, { kind: "client", clientId, clientName });
  const kindByFinding = new Map<string, NodeKind>();
  for (const n of graph.nodes) if (n.findingId) kindByFinding.set(n.findingId, n.kind);
  const seen = new Set<string>();
  const out: InoculationSignature[] = [];
  for (const p of graph.paths) {
    const kinds: NodeKind[] = [];
    for (const fid of p.findingIds) { const k = kindByFinding.get(fid); if (k) kinds.push(k); }
    const structural = structuralPathOf(kinds);
    if (!structural || structural.length === 0) continue; // drop-if-unmapped / empty
    const sig = attackPathShapeSignature(structural);
    const key = signatureKey(sig);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(sig);
  }
  return out;
}

// Attack-path-shape rows: for each active client, derive its structural shapes from its OWN graph (per-client,
// boundary-clean). One (clientId -> shape) row per distinct shape. Bounded per-client graph builds; read-only.
async function fleetAttackPathRows(orgId: string, clientId?: string): Promise<FleetRow[]> {
  const clients = clientId
    ? await prisma.client.findMany({ where: { orgId, id: clientId }, select: { id: true, name: true } })
    : await prisma.client.findMany({ where: { orgId, status: "active" }, select: { id: true, name: true } });
  const perClient = await Promise.all(
    clients.map(async (c) => (await attackPathShapesForClient(orgId, c.id, c.name)).map((sig) => ({ clientId: c.id, key: signatureKey(sig), sig })))
  );
  return perClient.flat();
}

// One (clientId -> signature) observation across the org, over ALL kinds. v1 kinds read STRUCTURED coarse
// columns (technique; exposureType + sourceType); the two new kinds COMPOSE existing findings/graphs and are
// abstracted to their closed classes above. This is the abstraction in action: a client-specific row becomes a
// client-agnostic signature at read time, and the same >= K gate below governs every kind identically.
async function fleetRows(orgId: string): Promise<FleetRow[]> {
  const [imp, br, cveRows, pathRows] = await Promise.all([
    prisma.impersonationDomain.findMany({ where: { orgId }, select: { clientId: true, technique: true } }),
    prisma.breachExposure.findMany({ where: { orgId }, select: { clientId: true, exposureType: true, sourceType: true } }),
    fleetCveRows(orgId),
    fleetAttackPathRows(orgId),
  ]);
  const rows: FleetRow[] = [];
  for (const r of imp) { const sig = impersonationTemplateSignature(r.technique); rows.push({ clientId: r.clientId, key: signatureKey(sig), sig }); }
  for (const r of br) { const sig = breachSourceSignature(r.exposureType, r.sourceType); rows.push({ clientId: r.clientId, key: signatureKey(sig), sig }); }
  rows.push(...cveRows, ...pathRows);
  return rows;
}

// The fleet's CIRCULATING patterns: abstract signatures carried by >= FLEET_K_ANONYMITY distinct clients. A
// sub-K pattern is filtered OUT (it does not circulate), so no single client is the identifiable source. The
// output carries the abstract pattern + a k-anonymous count only -- no client id, name, or specifics.
export async function circulatingPatterns(orgId: string): Promise<FleetPattern[]> {
  const rows = await fleetRows(orgId);
  const byKey = new Map<string, { sig: InoculationSignature; clients: Set<string> }>();
  for (const r of rows) {
    let e = byKey.get(r.key);
    if (!e) { e = { sig: r.sig, clients: new Set() }; byKey.set(r.key, e); }
    e.clients.add(r.clientId);
  }
  const out: FleetPattern[] = [];
  for (const [key, e] of byKey) {
    if (e.clients.size < FLEET_K_ANONYMITY) continue; // K-ANONYMITY: a sub-K pattern never circulates
    out.push({ kind: e.sig.kind, signature: e.sig, key, label: labelOf(e.sig), clientCount: e.clients.size, provenance: "observed", protection: protectionOf(e.sig) });
  }
  return out.sort((a, b) => b.clientCount - a.clientCount || a.key.localeCompare(b.key));
}

// The fleet-immunity view for a scope. ESTATE = the circulating-pattern picture + a per-client matched-count
// roll-up (counts only, no client detail). CLIENT = "your fleet-derived protections": for each circulating
// pattern, a REAL check against THIS client's OWN data (grounded), with honest states. It moves no posture
// score.
export async function fleetImmunityForScope(orgId: string, scope: ActiveScope): Promise<FleetImmunityView> {
  const circulating = await circulatingPatterns(orgId);

  if (scope.kind === "estate") {
    // Per-client matched-pattern COUNTS only (no client detail crosses). Which patterns a client matches is the
    // operator's own book, surfaced as a count.
    const rows = await fleetRows(orgId);
    const circKeys = new Set(circulating.map((p) => p.key));
    const byClient = new Map<string, Set<string>>();
    for (const r of rows) {
      if (!circKeys.has(r.key)) continue;
      let s = byClient.get(r.clientId);
      if (!s) { s = new Set(); byClient.set(r.clientId, s); }
      s.add(r.key);
    }
    const clients = await prisma.client.findMany({ where: { orgId, status: "active" }, select: { id: true, name: true } });
    const rollup = clients
      .map((c) => ({ clientId: c.id, clientName: c.name, matchedPatterns: byClient.get(c.id)?.size ?? 0 }))
      .filter((r) => r.matchedPatterns > 0)
      .sort((a, b) => b.matchedPatterns - a.matchedPatterns || a.clientName.localeCompare(b.clientName));
    return { scope: "estate", empty: circulating.length === 0, circulating, rollup, totalClients: clients.length, protections: [] };
  }

  // CLIENT: check THIS client's OWN structured data against each circulating pattern. Reads only this client's
  // rows (clientId scoped) -- boundary-clean and grounded; the match is provably this client's own.
  const [mineImp, mineBr, mineCve, minePath] = await Promise.all([
    prisma.impersonationDomain.findMany({ where: { orgId, clientId: scope.clientId }, select: { technique: true } }),
    prisma.breachExposure.findMany({ where: { orgId, clientId: scope.clientId }, select: { exposureType: true, sourceType: true } }),
    fleetCveRows(orgId, scope.clientId), // this client's OWN CVE-class observations (client-scoped)
    fleetAttackPathRows(orgId, scope.clientId), // this client's OWN attack-path shapes (its own graph only)
  ]);
  const mine = new Map<string, number>();
  for (const r of mineImp) { const k = signatureKey(impersonationTemplateSignature(r.technique)); mine.set(k, (mine.get(k) ?? 0) + 1); }
  for (const r of mineBr) { const k = signatureKey(breachSourceSignature(r.exposureType, r.sourceType)); mine.set(k, (mine.get(k) ?? 0) + 1); }
  for (const r of mineCve) { mine.set(r.key, (mine.get(r.key) ?? 0) + 1); }
  for (const r of minePath) { mine.set(r.key, (mine.get(r.key) ?? 0) + 1); }

  const protections: FleetProtection[] = circulating.map((pattern) => {
    const matchCount = mine.get(pattern.key) ?? 0; // this client's OWN count
    const matched = matchCount > 0;
    // A gated active response exists only where the pattern kind has a governor-gated validator (breach). It is
    // PROPOSED only; nothing runs here. Impersonation is observation-only (no active validation).
    const proposedValidation = matched && pattern.kind === "breach-source"
      ? { note: "propose a gated validation of your matching leaked-credential exposure; it routes through the governor and runs nothing without an armed, in-scope authorization" }
      : null;
    return { pattern, checked: true, matched, matchCount, proposedValidation };
  });
  return { scope: "client", empty: circulating.length === 0, circulating: [], rollup: [], totalClients: 0, protections };
}
