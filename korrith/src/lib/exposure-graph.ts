import type { Insight, Severity, AssetType, AssetEdgeSource } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { insightsForClient } from "@/lib/insights";
import { findingType, isSecurityFinding, capabilityOfSource } from "@/lib/cyber";
import { isCodeSignal, capSeverity } from "@/lib/argus/amplification-guard";
import type { ActiveScope } from "@/lib/profile";

/*
 * Exposure graph / attack-path view (CTEM prioritization). Findings are modelled as an
 * attack PATH, not a flat list: nodes are real assets and findings (internet-facing
 * surface, reachable service, privileged account, sensitive data layer); edges are
 * relationships that ALREADY exist in the data (an internet-reachable exposed DB port, a
 * privileged account without MFA). No fabrication: every node and edge derives from a real
 * finding; an empty scope is an empty graph, never an invented path.
 *
 * The boundary is respected: a client graph contains only that client's nodes (built from
 * insightsForClient), never estate-internal ones; the estate graph aggregates.
 */

export type NodeKind = "surface" | "service" | "privilege" | "data" | "host" | "code";
export type GraphNode = { id: string; kind: NodeKind; label: string; findingId: string | null; severity: Severity | null };
export type GraphEdge = { from: string; to: string; relation: string };
export type AttackPath = { id: string; title: string; severity: Severity; score: number; steps: string[]; findingIds: string[]; remediation: string };

export type ExposureGraph = {
  scopeLabel: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  paths: AttackPath[]; // ranked, highest combined severity first (break the cheapest link first)
  empty: boolean;
};

const SEV_WEIGHT: Record<Severity, number> = { critical: 100, high: 70, medium: 40, low: 15, info: 5 };
const maxSev = (a: Severity, b: Severity): Severity => (SEV_WEIGHT[a] >= SEV_WEIGHT[b] ? a : b);

// Classify a finding into the attack-graph node kind it represents. Deterministic, from
// the real finding only.
function classify(f: { title: string; recommendation: string | null; sourceAgent: string; entityType: string }): NodeKind | null {
  const t = `${f.title} ${f.recommendation ?? ""}`.toLowerCase();
  const cap = capabilityOfSource(f.sourceAgent);
  // Code-security findings become first-class graph nodes by their capability (more reliable than a
  // title regex). A hardcoded secret is a credential-foothold (privilege) node. A SAST flaw is a specific
  // reachable code path, so it is an exploitable-code node that joins a path ONLY where a real internet-
  // facing entry co-exists. A dependency CVE (vuln-scan) is deliberately NOT a graph node: outside-in we
  // cannot pin an imported library to a specific reachable endpoint, so claiming it is internet-reachable
  // would overclaim. It is triaged honestly by KEV/exploited-now and the reachability-in-code context
  // instead, keeping "imported-in-code" distinct from "internet-reachable".
  if (cap === "secret-scan") return "privilege";
  if (cap === "sast") return "code";
  // A CONFIRMED infostealer artifact on a host is a credential-theft foothold (an attacker is harvesting
  // credentials on the box), so it is a privilege node. A low-confidence "detected, not confirmed" indicator
  // is NOT a node (the confidence model prevents an over-escalated compromise claim): only the confirmed
  // finding (whose title says CONFIRMED) becomes a foothold node, never a weak single indicator.
  if (cap === "infostealer-artifacts") return /artifact confirmed/.test(t) ? "privilege" : null;
  // A CONFIRMED known-malicious dependency (sbom package-supply-chain integrity) is a compromise foothold:
  // malicious code is present in the build/runtime, so it is a privilege node, exactly like a confirmed
  // infostealer artifact. The advisory-tier sbom findings (a typosquat near-miss, missing/weak provenance, a
  // copyleft license, coverage unavailable) are deliberately NOT graph nodes: they are real findings but not
  // a confirmed internet-reachable compromise, so promoting them would overclaim. Only the CONFIRMED
  // malicious match (whose title carries the CONFIRMED phrase) becomes a node.
  if (cap === "sbom") return /malicious (package|dependency) confirmed/.test(t) ? "privilege" : null;
  // The Layer 2 ransomware-resilience posture is a SYNTHESIS of existing graph nodes (a reachable data store
  // plus a host EDR signal), not a new asset. It is never its own node (that would double-count the data /
  // service nodes it composes); it surfaces as a finding and proposes the gated Layer 3 validation instead.
  if (cap === "ransomware-posture") return null;
  // AI exposure (ai-bom): an exposed model/inference endpoint is a genuinely internet-reachable service node;
  // an exposed (redacted) LLM API key, an over-privileged AI service account, or a shadow-AI grant is a
  // credential / over-privileged-access foothold (privilege node). The ML-BOM inventory itself is not a node.
  if (cap === "ai-bom") {
    if (/exposed ai .*(endpoint|runtime|completion|inference|embedding)|model (server|endpoint)/.test(t)) return "service";
    if (/api key|service account|shadow ai/.test(t)) return "privilege";
    return null;
  }
  // A configuration-posture (CIS / Trivy misconfiguration) finding is a hardening item on the estate's OWN
  // config, NOT a confirmed internet-reachable exposure: outside-in we cannot pin a Dockerfile/CIS check to
  // a specific reachable endpoint, so promoting it to a severe "data"/"privilege" attack-path node by a
  // loose title keyword (for example the word "secret" in a Dockerfile-secrets check) would OVERCLAIM. Like
  // a dependency CVE (vuln-scan), it is deliberately NOT a graph node: it still surfaces as a real finding
  // and feeds the per-finding remediation roadmap, but it never fabricates a severe attack path on its own.
  if (cap === "config-posture") return null;
  // Cloud-posture (CSPM) findings: only a GENUINELY internet-exposed cloud resource becomes an attack-path
  // node (read directly from the cloud config, so it is a confirmed exposure, not a "detected, not
  // validated" signal). A public storage bucket / public database snapshot / public machine image is a
  // publicly reachable data/asset node; a security group open to 0.0.0.0/0 or a publicly accessible
  // database instance is an internet-reachable service node. A non-exposure cloud finding (unencrypted
  // storage, disabled logging, no MFA, an over-permissive IAM policy) is a real finding but NOT an
  // internet-facing attack node, so it does not fabricate a severe path. The exposure phrases below are
  // emitted verbatim by the CSPM check titles, so this matching is grounded in the real finding.
  if (cap === "cloud-posture") {
    if (/public (s3 )?bucket|public (rds )?snapshot|public (ami|machine image)|publicly readable/.test(t)) return "data";
    if (/open to 0\.0\.0\.0\/0|security group open|publicly accessible (rds|database)/.test(t)) return "service";
    return null;
  }
  if (/exposed service|exposed (postgres|mysql|database|db|ftp) port|:5432|:3306|:21\b|open ports?/.test(t)) return "service";
  if (/no mfa|mfa not (enforced|enabled)|without mfa|privileged account|admin (account|without)|over-privileged|privilege creep|high-risk scope|risky oauth|oauth grant/.test(t)) return "privilege";
  // An Active Directory privilege-escalation foothold toward Domain Admin (a DCSync-capable account,
  // unconstrained Kerberos delegation, a kerberoastable / AS-REP-roastable account, reversible-encryption
  // credentials, or a risky ACL toward tier-0) is a credential / over-privileged-access node. These terms
  // are emitted verbatim by the AD posture reader, so the match is grounded (AD-specific, not a loose
  // keyword). A non-priv-esc AD finding (stale accounts, weak password policy) does not match here.
  if (/dcsync|kerberoastable|as-?rep[\s-]?roast|unconstrained kerberos delegation|reversible encryption|risky (kerberos )?delegation|risky acl/.test(t)) return "privilege";
  // A breach/stealer credential exposure is a credential foothold (an attacker already holds a valid
  // credential), so it correlates as a privilege node in the attack-path graph.
  if (/leaked credential|credential exposure|stealer.?log|exposed corporate account|breach corpus/.test(t)) return "privilege";
  if (/database|data (layer|store)|backup (exposed|file)|exposed \.env|exposed \.git|secret/.test(t)) return "data";
  if (/no assigned host|host posture|host (is )?unverifiable/.test(t)) return "host";
  if (findingType(f as Insight) === "tls" || findingType(f as Insight) === "headers" || /security headers|exposed/.test(t)) return "surface";
  return null;
}

// Pure: correlate the real findings into ranked attack paths. A path forms only when two
// real, related findings exist (e.g. an exposed DB service plus a privileged account
// without MFA = a takeover path). Never invents a path from a single isolated finding.
export function correlateAttackPaths(
  findings: { id: string; title: string; recommendation: string | null; severity: Severity; sourceAgent: string; entityType: string }[],
  // The amplification guard: a code finding's id is in corroboratedCodeIds when it carries a real
  // active-exploitation signal (KEV / exploited-now) or a Layer 3 validation. A code finding NOT in the
  // set is reachable-only (a correlation, not exploitation), so its exploitable-entry path is held at a
  // capped, non-severe tier and framed "detected, not validated". Default empty: an uncorroborated code
  // finding never produces a severe path on its own.
  opts: { corroboratedCodeIds?: Set<string> } = {}
): { nodes: GraphNode[]; edges: GraphEdge[]; paths: AttackPath[] } {
  const corroboratedCodeIds = opts.corroboratedCodeIds ?? new Set<string>();
  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];
  const byKind = new Map<NodeKind, typeof findings>();
  for (const f of findings) {
    const kind = classify(f);
    if (!kind) continue;
    nodes.push({ id: `n:${f.id}`, kind, label: f.title, findingId: f.id, severity: f.severity });
    const arr = byKind.get(kind) ?? [];
    arr.push(f);
    byKind.set(kind, arr);
  }

  const services = byKind.get("service") ?? [];
  const privileges = byKind.get("privilege") ?? [];
  const data = byKind.get("data") ?? [];
  const surfaces = byKind.get("surface") ?? [];
  const codes = byKind.get("code") ?? [];

  const paths: AttackPath[] = [];

  // Code-security findings become first-class path nodes ONLY where a real reachability link exists: an
  // internet-facing entry (a surface or a reachable service) is present in the same scope. The edge is
  // entry -> exploitable code. A code finding with NO internet-facing entry in scope gets NO edge and
  // stays in its own silo (it remains a node but never a path), the graph's grounding rule. This is a
  // correlation (reachable code + an internet-facing entry), NOT proof: only Layer 3 validation proves
  // exploitability, so the path reads "detected, not validated" in the triage, never "proven".
  const entries = [...surfaces, ...services];
  for (const code of codes) {
    // Pick the highest-severity internet-facing entry as the fronting node (deterministic, bounded).
    const entry = [...entries].sort((a, b) => SEV_WEIGHT[b.severity] - SEV_WEIGHT[a.severity] || a.id.localeCompare(b.id))[0];
    if (!entry || entry.id === code.id) continue;
    edges.push({ from: `n:${entry.id}`, to: `n:${code.id}`, relation: "internet-facing entry fronts an exploitable code finding (reachability link, not exploit proof)" });
    // Amplification guard: a reachable-only, unvalidated code finding is a correlation, not a proven
    // exploit, so its path is held at a capped, non-severe tier (it does not escalate the whole path to
    // the code finding's own high/critical severity on reachability alone). A code finding corroborated by
    // an active-exploitation signal (KEV / exploited-now) or a Layer 3 validation keeps its full severity
    // and escalates legitimately. Non-code entries are unaffected. This caps the TRIAGE priority only; it
    // moves no posture score.
    const corroborated = !isCodeSignal(code.sourceAgent) || corroboratedCodeIds.has(code.id);
    const codeSev = corroborated ? code.severity : capSeverity(code.severity);
    const severity = corroborated ? maxSev(entry.severity, codeSev) : maxSev(capSeverity(entry.severity), codeSev);
    const validatedTail = corroborated
      ? "code execution / data access (corroborated: reachable and actively exploited or Layer 3 validated)"
      : "potential code path (detected, not validated; reachability is a correlation, not proof of exploitability)";
    paths.push({
      id: `path:code:${entry.id}:${code.id}`,
      title: corroborated
        ? `Exploitable-entry path: ${entry.title} fronts ${code.title}`
        : `Possible exploitable-entry path (detected, not validated): ${entry.title} fronts ${code.title}`,
      severity,
      score: SEV_WEIGHT[entry.severity] + SEV_WEIGHT[codeSev] + (corroborated ? 25 : 0),
      steps: ["internet-facing entry", `entry: ${entry.title}`, `${corroborated ? "exploitable code" : "unvalidated code finding"}: ${code.title}`, validatedTail],
      findingIds: [entry.id, code.id],
      remediation: "Break the cheapest link first: restrict the internet-facing entry, and remediate the code finding (patch or remove the imported package, or fix the flagged code path). Confirm exploitability with a gated Layer 3 validation; until then it is detected, not validated.",
    });
  }

  // Takeover path: an internet-reachable exposed service (DB/FTP port) plus a privileged
  // account without MFA. The classic correlation, formalised as a graph edge + path.
  for (const svc of services) {
    for (const priv of privileges) {
      edges.push({ from: `n:${svc.id}`, to: `n:${priv.id}`, relation: "reachable service enables credential use against a weak-auth account" });
      const severity = maxSev("high", maxSev(svc.severity, priv.severity));
      paths.push({
        id: `path:${svc.id}:${priv.id}`,
        title: `Takeover path: ${svc.title} reachable, then ${priv.title}`,
        severity,
        score: SEV_WEIGHT[svc.severity] + SEV_WEIGHT[priv.severity] + 30,
        steps: ["internet-facing surface", `reachable service: ${svc.title}`, `weak-auth privilege: ${priv.title}`, "account takeover"],
        findingIds: [svc.id, priv.id],
        remediation: "Break the cheapest link first: restrict the exposed service to a private network or VPN, then enforce MFA on the privileged account. Closing either link breaks this path.",
      });
    }
    // A reachable service over a sensitive data layer (exposed DB to the data store).
    for (const d of data) {
      if (d.id === svc.id) continue;
      edges.push({ from: `n:${svc.id}`, to: `n:${d.id}`, relation: "reachable service exposes the sensitive data layer" });
      const severity = maxSev(svc.severity, d.severity);
      paths.push({
        id: `path:${svc.id}:${d.id}`,
        title: `Data-exposure path: ${svc.title} reaches ${d.title}`,
        severity,
        score: SEV_WEIGHT[svc.severity] + SEV_WEIGHT[d.severity] + 20,
        steps: ["internet-facing surface", `reachable service: ${svc.title}`, `sensitive data: ${d.title}`, "data exfiltration"],
        findingIds: [svc.id, d.id],
        remediation: "Break the cheapest link first: restrict the exposed service and remove the publicly reachable data layer, then re-scan.",
      });
    }
    // Edge from the entry surface to the reachable service (entry to reachability).
    for (const s of surfaces) {
      if (s.id === svc.id) continue;
      edges.push({ from: `n:${s.id}`, to: `n:${svc.id}`, relation: "internet-facing surface fronts the reachable service" });
    }
  }

  // Rank highest combined score first: the prioritized remediation order.
  paths.sort((a, b) => b.score - a.score || a.title.localeCompare(b.title));
  return { nodes, edges, paths };
}

export async function buildExposureGraph(
  orgId: string,
  scope: ActiveScope,
  // The amplification guard's corroboration signal. Callers that already compute the active-exploitation
  // sets (KEV / exploited-now) can pass them so a reachable, actively-exploited code finding escalates
  // legitimately. When omitted, corroboration defaults to Layer 3 validation only (read from the rows, no
  // extra query, no recursion), so an uncorroborated code finding is held at a capped, non-severe tier.
  opts: { corroboratedCodeIds?: Set<string> } = {}
): Promise<ExposureGraph> {
  const scopeLabel = scope.kind === "client" ? scope.clientName : "estate";
  let findings: Insight[];
  if (scope.kind === "client") {
    const sites = await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } });
    // insightsForClient returns ONLY the client's own (client/site) findings, never
    // estate-internal (platform) ones, so the client graph never contains an estate node.
    findings = await insightsForClient(orgId, scope.clientId, sites.map((s) => s.id));
  } else {
    findings = await prisma.insight.findMany({ where: { orgId, status: { in: ["open", "acknowledged"] } }, orderBy: { createdAt: "desc" } });
  }
  // Security findings only (operational/onboarding items are not attack-graph nodes).
  const sec = findings.filter((f) => isSecurityFinding(f));
  // Default corroboration: a Layer 3-validated finding (confirmed_live / emulated_benign_proof). The
  // caller may widen this with the active-exploitation sets it already holds.
  const corroboratedCodeIds = opts.corroboratedCodeIds ?? new Set(sec.filter((f) => f.validationStatus === "confirmed_live" || f.validationStatus === "emulated_benign_proof").map((f) => f.id));
  const { nodes, edges, paths } = correlateAttackPaths(sec.map((f) => ({ id: f.id, title: f.title, recommendation: f.recommendation, severity: f.severity, sourceAgent: f.sourceAgent, entityType: f.entityType })), { corroboratedCodeIds });
  return { scopeLabel, nodes, edges, paths, empty: paths.length === 0 };
}

/*
 * Anticipation: reason 2 to 3 hops AHEAD over the REAL exposure graph. Starting from each already
 * CONFIRMED exposure, walk the existing edges forward to the highest-value reachable target,
 * producing ANTICIPATED paths clearly labelled anticipated (NOT confirmed). This WALKS NOTHING and
 * invents no node or edge: it only follows relationships already present in the data, projecting
 * where an attacker could pivot next from a foothold we have actually confirmed.
 */
export type AnticipatedPath = {
  id: string;
  title: string;
  severity: Severity; // the highest node severity along the anticipated path
  score: number;
  steps: string[];
  findingIds: string[]; // ordered, real finding ids along the path
  endTarget: string; // the highest-value reachable target's label
  startConfirmedFindingId: string; // the confirmed foothold this projection starts from
  nextHopFindingId: string | null; // the first NOT-yet-confirmed hop (the one validation worth running)
  remediation: string;
  anticipated: true; // never confirmed: this is a projection over the real graph
};

const ANTICIPATE_VALUE: Record<NodeKind, number> = { data: 4, privilege: 3, code: 3, service: 2, host: 1, surface: 0 };

// Walk the real graph forward from each confirmed node, up to maxHops, to the highest-value
// reachable target. Pure and deterministic. confirmedFindingIds are the real ids whose finding is
// already confirmed_live; a path must START at one of them (a real foothold), never a guess.
export function anticipatePaths(graph: ExposureGraph, confirmedFindingIds: Set<string>, maxHops = 3): AnticipatedPath[] {
  const nodeById = new Map(graph.nodes.map((n) => [n.id, n]));
  const adj = new Map<string, string[]>();
  for (const e of graph.edges) {
    const a = adj.get(e.from) ?? [];
    a.push(e.to);
    adj.set(e.from, a);
  }
  const out: AnticipatedPath[] = [];
  const seenPathKeys = new Set<string>();

  for (const start of graph.nodes) {
    if (!start.findingId || !confirmedFindingIds.has(start.findingId)) continue;
    // DFS forward up to maxHops, collecting each reachable onward node as a candidate endpoint.
    const stack: { path: GraphNode[] }[] = [{ path: [start] }];
    while (stack.length) {
      const { path } = stack.pop()!;
      const last = path[path.length - 1];
      const nexts = (adj.get(last.id) ?? []).map((id) => nodeById.get(id)).filter((n): n is GraphNode => !!n && !path.some((p) => p.id === n.id));
      for (const n of nexts) {
        const ext = [...path, n];
        // Record a candidate anticipated path (at least one hop beyond the confirmed start).
        if (ext.length >= 2) {
          const key = ext.map((x) => x.id).join(">");
          if (!seenPathKeys.has(key)) {
            seenPathKeys.add(key);
            const findingIds = ext.map((x) => x.findingId).filter((x): x is string => !!x);
            const sev = ext.reduce<Severity>((acc, x) => maxSev(acc, x.severity ?? "low"), "info");
            const nextHop = ext.find((x) => x.findingId && !confirmedFindingIds.has(x.findingId));
            const end = ext[ext.length - 1];
            out.push({
              id: `anticipate:${ext.map((x) => x.findingId ?? "x").join(":")}`,
              title: `Anticipated path: ${start.label} pivots to ${end.label}`,
              severity: sev,
              score: ext.reduce((s, x) => s + SEV_WEIGHT[x.severity ?? "low"], 0) + ANTICIPATE_VALUE[end.kind] * 10,
              steps: ext.map((x) => `${x.kind}: ${x.label}`),
              findingIds,
              endTarget: end.label,
              startConfirmedFindingId: start.findingId!,
              nextHopFindingId: nextHop?.findingId ?? null,
              remediation: `Pre-emptively break the link from ${start.label} before an attacker pivots to ${end.label}: restrict or remediate the intermediate exposure, then re-validate.`,
              anticipated: true,
            });
          }
        }
        if (ext.length < maxHops + 1) stack.push({ path: ext });
      }
    }
  }
  // Highest-value, highest-severity projection first; deterministic tie-break by id.
  out.sort((a, b) => b.score - a.score || a.id.localeCompare(b.id));
  return out;
}

/*
 * Asset overlay of the exposure graph (Phase C1, PURELY ADDITIVE STRUCTURE). This is a SEPARATE structure
 * from buildExposureGraph above: it is NOT merged into the finding-graph's nodes/edges/paths, because every
 * existing consumer aggregates over those (layer counts, kind filters, path counts). Keeping the asset
 * overlay separate is what makes the zero-regression guarantee hold: buildExposureGraph and
 * correlateAttackPaths are byte-identical whether or not any AssetRecord or AssetEdge exists.
 *
 * The overlay carries the NON-WEBSITE AssetRecord nodes (a website asset is already represented by its
 * Site in the finding-graph, so it is NEVER a second node here) and the grounded AssetEdges between them.
 * Existing graph REASONING does not read this overlay yet (that is a later phase); it is structure only.
 *
 * HONEST REACHABILITY: an asset node with no incident edge is ISOLATED (present, but no reachability path),
 * producing honest-empty exposure. No edge is ever fabricated, assumed, or default-reachable.
 */
export type AssetGraphNode = {
  id: string; // `asset:${assetId}` (a distinct id space from the finding-graph's `n:${findingId}`)
  assetId: string;
  type: AssetType;
  label: string;
  identifier: string | null; // honest-null where the asset has no network identifier
  crownJewel: boolean;
  dataSensitivityYears: number | null;
  ownershipVerified: boolean;
  isolated: boolean; // no incident edge: present but with no reachability path (honest-empty exposure)
};
export type AssetGraphEdge = {
  id: string;
  from: string; // `asset:${fromAssetId}`
  to: string; // `asset:${toAssetId}` or `site:${toSiteId}`
  fromLabel: string;
  toLabel: string;
  toKind: "asset" | "site";
  relation: string;
  source: AssetEdgeSource; // operator_declared | evidence_observed; never assumed
  candidate: boolean; // an operator-declared edge is candidate-until-verified; an observed edge is grounded
};
export type AssetGraph = {
  scopeLabel: string;
  nodes: AssetGraphNode[];
  edges: AssetGraphEdge[];
  isolatedNodeIds: string[]; // the asset nodes with no grounded edge (no reachability)
  empty: boolean; // no non-website asset nodes at all
};

// An operator-declared edge is candidate-until-verified; an evidence-observed edge is grounded.
export function edgeIsCandidate(source: AssetEdgeSource): boolean {
  return source === "operator_declared";
}

// Build the asset overlay for ONE client. Non-website AssetRecords become nodes (a website asset stays
// represented by its Site, never duplicated). AssetEdges become the grounded relationships. A node with no
// incident edge is isolated. Reads only AssetRecord + AssetEdge; touches nothing the finding-graph reads.
export async function buildAssetGraph(orgId: string, clientId: string, clientName: string): Promise<AssetGraph> {
  const records = await prisma.assetRecord.findMany({
    where: { orgId, clientId, type: { not: "website" } }, // no double-count: a website asset is its Site
    orderBy: [{ crownJewel: "desc" }, { name: "asc" }],
  });
  const nodeIds = new Set(records.map((r) => `asset:${r.id}`));
  const assetLabelById = new Map(records.map((r) => [r.id, r.name]));

  // Edges whose SOURCE asset is one of this client's non-website nodes. The target may be another asset or
  // a Site (a website target is honest: it points at the Site, the website's real representation).
  const rawEdges = await prisma.assetEdge.findMany({ where: { orgId, clientId, fromAssetId: { in: records.map((r) => r.id) } } });
  const toSiteIds = rawEdges.map((e) => e.toSiteId).filter((x): x is string => !!x);
  const toAssetIds = rawEdges.map((e) => e.toAssetId).filter((x): x is string => !!x);
  const sites = toSiteIds.length ? await prisma.site.findMany({ where: { orgId, id: { in: toSiteIds } }, select: { id: true, name: true } }) : [];
  const extraAssets = toAssetIds.length ? await prisma.assetRecord.findMany({ where: { orgId, id: { in: toAssetIds } }, select: { id: true, name: true } }) : [];
  const siteLabelById = new Map(sites.map((s) => [s.id, s.name]));
  for (const a of extraAssets) if (!assetLabelById.has(a.id)) assetLabelById.set(a.id, a.name);

  const edges: AssetGraphEdge[] = rawEdges.map((e) => {
    const toKind: "asset" | "site" = e.toSiteId ? "site" : "asset";
    const to = e.toSiteId ? `site:${e.toSiteId}` : `asset:${e.toAssetId}`;
    const toLabel = e.toSiteId ? siteLabelById.get(e.toSiteId) ?? "site" : assetLabelById.get(e.toAssetId!) ?? "asset";
    return { id: e.id, from: `asset:${e.fromAssetId}`, to, fromLabel: assetLabelById.get(e.fromAssetId) ?? "asset", toLabel, toKind, relation: e.relation, source: e.source, candidate: edgeIsCandidate(e.source) };
  });

  // Incident = appears as the source or the (asset) target of any edge. A node touched by no edge is
  // isolated: present in the graph but with no reachability path (honest-empty, never a fabricated edge).
  const incident = new Set<string>();
  for (const e of edges) {
    incident.add(e.from);
    if (e.toKind === "asset" && nodeIds.has(e.to)) incident.add(e.to);
  }
  const nodes: AssetGraphNode[] = records.map((r) => {
    const id = `asset:${r.id}`;
    return { id, assetId: r.id, type: r.type, label: r.name, identifier: r.identifier, crownJewel: r.crownJewel, dataSensitivityYears: r.dataSensitivityYears, ownershipVerified: r.ownershipVerified, isolated: !incident.has(id) };
  });
  const isolatedNodeIds = nodes.filter((n) => n.isolated).map((n) => n.id);
  return { scopeLabel: clientName, nodes, edges, isolatedNodeIds, empty: nodes.length === 0 };
}

// The estate roll-up of the asset overlay: per-client COUNTS and indicators ONLY (node count, edge count,
// isolated count), never a single client's graph detail (client-boundary). Moves no score.
export type AssetGraphClientRollup = { clientId: string; clientName: string; nodeCount: number; edgeCount: number; isolatedCount: number };
export type AssetGraphPortfolio = { clients: AssetGraphClientRollup[]; totalNodes: number; totalEdges: number; totalIsolated: number };

export async function assetGraphPortfolio(orgId: string): Promise<AssetGraphPortfolio> {
  const clients = await prisma.client.findMany({ where: { orgId }, select: { id: true, name: true }, orderBy: { name: "asc" } });
  const out: AssetGraphClientRollup[] = [];
  let totalNodes = 0;
  let totalEdges = 0;
  let totalIsolated = 0;
  for (const c of clients) {
    const g = await buildAssetGraph(orgId, c.id, c.name);
    const isolatedCount = g.isolatedNodeIds.length;
    out.push({ clientId: c.id, clientName: c.name, nodeCount: g.nodes.length, edgeCount: g.edges.length, isolatedCount });
    totalNodes += g.nodes.length;
    totalEdges += g.edges.length;
    totalIsolated += isolatedCount;
  }
  return { clients: out, totalNodes, totalEdges, totalIsolated };
}

/*
 * Asset EXTENSIONS for blast-radius and attack-paths (Phase C2b, ADDITIVE). A non-website asset enters a
 * blast radius or an attack path ONLY along a grounded edge: the C1/C2a semantic is that the source asset
 * sits BEHIND its target Site, so compromising or reaching a Site reaches the asset behind it. An
 * operator-declared edge is a CANDIDATE extension (asserted reachability, not verified); an
 * evidence-observed edge is a stronger OBSERVED extension. The grade is always shown and never inflated.
 * An asset with no grounded edge appears in NO extension (isolated = absent; no fabricated reachability).
 */
export type AssetExtensionGrade = "candidate" | "observed";
export type AssetExtension = {
  assetId: string;
  assetName: string;
  assetType: AssetType;
  crownJewel: boolean;
  dataSensitivityYears: number | null;
  edgeGrade: AssetExtensionGrade; // candidate (operator-declared) | observed (evidence-observed); never inflated
  edgeSource: AssetEdgeSource;
  edgeRelation: string;
  behindSiteId: string; // the in-radius / in-path Site the asset sits behind (its grounded reachability)
  behindSiteLabel: string;
};

const gradeOf = (source: AssetEdgeSource): AssetExtensionGrade => (edgeIsCandidate(source) ? "candidate" : "observed");
const gradeRank = (g: AssetExtensionGrade): number => (g === "observed" ? 1 : 0);

// The non-website assets grounded-edged BEHIND any of the given in-scope Sites. Real-edge-only: an asset
// appears only along a real AssetEdge to one of these Sites; an isolated asset never appears. Deduped by
// asset, keeping the STRONGEST grade (observed over candidate) and a deterministic behind-site. Scope-bound
// (a client scope reads only its own edges), so it never crosses the client boundary. Read-only.
export async function assetExtensionsBehindSites(orgId: string, scope: ActiveScope, siteIds: Set<string>): Promise<AssetExtension[]> {
  if (siteIds.size === 0) return [];
  const edges = await prisma.assetEdge.findMany({
    where: { orgId, toSiteId: { in: [...siteIds] }, ...(scope.kind === "client" ? { clientId: scope.clientId } : {}) },
    include: { fromAsset: { select: { id: true, name: true, type: true, crownJewel: true, dataSensitivityYears: true } }, toSite: { select: { id: true, name: true } } },
  });
  // Dedup by asset: one extension per asset, strongest grade, deterministic behind-site.
  const byAsset = new Map<string, AssetExtension>();
  for (const e of edges) {
    const a = e.fromAsset;
    if (!a || a.type === "website" || !e.toSiteId || !e.toSite) continue; // a website asset is its Site, never an extension
    const grade = gradeOf(e.source);
    const ext: AssetExtension = {
      assetId: a.id,
      assetName: a.name,
      assetType: a.type,
      crownJewel: a.crownJewel,
      dataSensitivityYears: a.dataSensitivityYears,
      edgeGrade: grade,
      edgeSource: e.source,
      edgeRelation: e.relation,
      behindSiteId: e.toSiteId,
      behindSiteLabel: e.toSite.name,
    };
    const prev = byAsset.get(a.id);
    if (!prev || gradeRank(grade) > gradeRank(prev.edgeGrade) || (gradeRank(grade) === gradeRank(prev.edgeGrade) && e.toSiteId < prev.behindSiteId)) {
      byAsset.set(a.id, ext);
    }
  }
  return [...byAsset.values()].sort(
    (x, y) => gradeRank(y.edgeGrade) - gradeRank(x.edgeGrade) || (y.crownJewel ? 1 : 0) - (x.crownJewel ? 1 : 0) || x.assetName.localeCompare(y.assetName)
  );
}

// Per-path asset extensions for the attack-path surface (ADDITIVE; correlateAttackPaths/buildExposureGraph
// are untouched and byte-identical). A path can extend into a non-website asset that is grounded-edged
// behind a Site touched by the path's findings. Returns a map pathId -> extensions; a path with no grounded
// asset behind it is simply absent from the map (honest-empty). Batched: one site lookup, one edge query.
export async function attackPathAssetExtensions(orgId: string, scope: ActiveScope, graph: ExposureGraph): Promise<Record<string, AssetExtension[]>> {
  if (graph.paths.length === 0) return {};
  // The Site behind each finding node along any path (entityType site). One query for all path findings.
  const allFindingIds = [...new Set(graph.paths.flatMap((p) => p.findingIds))];
  if (allFindingIds.length === 0) return {};
  const findings = await prisma.insight.findMany({ where: { orgId, id: { in: allFindingIds }, entityType: "site" }, select: { id: true, entityId: true } });
  const siteByFinding = new Map(findings.map((f) => [f.id, f.entityId]));
  const allSiteIds = new Set(findings.map((f) => f.entityId));
  const extensions = await assetExtensionsBehindSites(orgId, scope, allSiteIds);
  if (extensions.length === 0) return {};
  const extBySite = new Map<string, AssetExtension[]>();
  for (const ext of extensions) {
    const arr = extBySite.get(ext.behindSiteId) ?? [];
    arr.push(ext);
    extBySite.set(ext.behindSiteId, arr);
  }
  const out: Record<string, AssetExtension[]> = {};
  for (const p of graph.paths) {
    const sites = new Set(p.findingIds.map((fid) => siteByFinding.get(fid)).filter((s): s is string => !!s));
    const exts: AssetExtension[] = [];
    const seen = new Set<string>();
    for (const s of sites) for (const ext of extBySite.get(s) ?? []) if (!seen.has(ext.assetId)) { seen.add(ext.assetId); exts.push(ext); }
    if (exts.length) out[p.id] = exts;
  }
  return out;
}

// Wrap an anticipated path set into an ExposureGraph shape so the SAME optimizeRemediation min-cut
// runs over it (reusing the proven pattern). The min fix set over anticipated paths is the single
// cheapest pre-emptive fix that breaks the most projected pivots.
export function anticipatedGraph(graph: ExposureGraph, anticipated: AnticipatedPath[]): ExposureGraph {
  const paths: AttackPath[] = anticipated.map((p) => ({ id: p.id, title: p.title, severity: p.severity, score: p.score, steps: p.steps, findingIds: p.findingIds, remediation: p.remediation }));
  return { scopeLabel: graph.scopeLabel, nodes: graph.nodes, edges: graph.edges, paths, empty: paths.length === 0 };
}
