import type { ActorType, Insight, InsightState, Prisma, Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";
import { notifyHighInsight } from "@/lib/notify";
import { isSecurityFinding, isHostLinkageFinding } from "@/lib/cyber";
import { isDomainScannable } from "@/lib/domain-verify";

/*
 * Insight lifecycle. Findings carry a severity, a source agent, a link to the
 * entity they concern, and a status that moves open -> acknowledged -> resolved.
 * The insights inbox and the Argus stream both read from here. Every status
 * change records an audit entry. Org scoped.
 */

export type CreateInsightInput = {
  orgId: string;
  title: string;
  severity: Severity;
  sourceAgent: string;
  entityType: string;
  entityId: string;
  recommendation?: string | null;
  eventId?: string | null;
  actorType?: ActorType;
  actorId?: string | null;
  // The real finding ids this insight was derived from (the Argus grounding spine).
  derivedFrom?: string[];
  // Finding-detail S4: the reader's structured, typed facts for this finding. Optional
  // everywhere; when omitted (undefined) Prisma skips the column and it stays NULL, so a
  // caller that supplies nothing behaves exactly as today. Purely additive.
  evidence?: Prisma.InputJsonValue;
};

// The material signature of a finding: a stable hash of its title and severity. An
// accepted finding stores this at acceptance; a later sweep re-derives it for the
// same finding, so a material change (e.g. a severity escalation) re-opens the
// accepted risk rather than leaving it silently accepted. Pure and exported.
export function findingSignature(title: string, severity: string): string {
  const s = `${title}|${severity}`;
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
  return h.toString(36);
}

// The control mapping for documented risk acceptance, surfaced on accepted findings.
export const RISK_ACCEPTANCE_MAPPING =
  "Risk acceptance is a recognized risk treatment: SOC 2 CC3.2 and CC9.1 (risk identification and mitigation decisions) and ISO 27001 Clause 6.1.3 (risk treatment) with controls A.5.36 and A.5.7. An accepted risk is documented and owned with a rationale, not remediated.";

export async function createInsight(input: CreateInsightInput): Promise<Insight> {
  // Risk-acceptance re-validation. If an ACCEPTED finding with the same identity
  // already exists, never create a duplicate open finding. When its material
  // signature is unchanged the acceptance stands (return it untouched); when the
  // signature materially changed (e.g. the severity escalated) RE-OPEN it so the
  // risk re-surfaces rather than staying silently accepted.
  const accepted = await prisma.insight.findFirst({
    where: { orgId: input.orgId, status: "accepted", sourceAgent: input.sourceAgent, entityType: input.entityType, entityId: input.entityId, title: input.title },
  });
  if (accepted) {
    const sig = findingSignature(input.title, input.severity);
    if (accepted.acceptSignature === sig) return accepted;
    const reopened = await prisma.insight.update({
      where: { id: accepted.id },
      data: {
        status: "open",
        severity: input.severity,
        recommendation: input.recommendation ?? accepted.recommendation,
        // Refresh evidence alongside recommendation on re-open (undefined skips the column,
        // preserving the existing value, exactly as `?? accepted.recommendation` preserves text).
        evidence: input.evidence,
        acceptedAt: null,
        acceptedBy: null,
        acceptanceRationale: null,
        acceptSignature: null,
      },
    });
    await recordAudit({
      orgId: input.orgId,
      actorType: input.actorType ?? "argus",
      actorId: input.actorId ?? null,
      action: "insight.reopened",
      entityType: "insight",
      entityId: reopened.id,
      before: { status: "accepted" },
      after: { status: "open", reason: "the accepted finding's signature materially changed on a later sweep" },
    });
    return reopened;
  }

  const insight = await prisma.insight.create({
    data: {
      orgId: input.orgId,
      title: input.title,
      severity: input.severity,
      sourceAgent: input.sourceAgent,
      entityType: input.entityType,
      entityId: input.entityId,
      recommendation: input.recommendation ?? null,
      eventId: input.eventId ?? null,
      derivedFrom: input.derivedFrom ?? [],
      // Undefined skips the column, so a new finding whose reader supplies no evidence is
      // stored with evidence = NULL, identical to today. Set only when the reader provides it.
      evidence: input.evidence,
      status: "open",
    },
  });

  await recordAudit({
    orgId: input.orgId,
    actorType: input.actorType ?? "argus",
    actorId: input.actorId ?? null,
    action: "insight.created",
    entityType: "insight",
    entityId: insight.id,
    after: { title: insight.title, severity: insight.severity, status: insight.status },
  });

  // Reach a human off-screen for high and critical findings. Fail soft.
  void notifyHighInsight(insight).catch(() => {});

  return insight;
}

// Accept a finding as a documented risk. Requires a written rationale; records the
// actor, the timestamp and the material signature at acceptance. Accepted is a
// distinct state, excluded from the open-findings count and tiles (those query
// open/acknowledged) but never deleted or hidden: it stays in the accepted-risks
// view and is fully auditable. A resolved finding cannot be accepted.
export type AcceptResult = { ok: boolean; error?: string; insight?: Insight };
export async function acceptInsight(
  orgId: string,
  id: string,
  opts: { rationale: string; actorId?: string | null }
): Promise<AcceptResult> {
  const rationale = (opts.rationale ?? "").replace(/\s+/g, " ").trim();
  if (rationale.length < 10) return { ok: false, error: "A written rationale (at least 10 characters) is required to accept a risk." };
  const current = await prisma.insight.findFirst({ where: { id, orgId } });
  if (!current) return { ok: false, error: "finding not found" };
  if (current.status === "resolved") return { ok: false, error: "a resolved finding cannot be accepted" };
  const updated = await prisma.insight.update({
    where: { id: current.id },
    data: {
      status: "accepted",
      acceptedAt: new Date(),
      acceptedBy: opts.actorId ?? null,
      acceptanceRationale: rationale.slice(0, 2000),
      acceptSignature: findingSignature(current.title, current.severity),
      resolvedAt: null,
    },
  });
  await recordAudit({
    orgId,
    actorType: "user",
    actorId: opts.actorId ?? null,
    action: "insight.accepted",
    entityType: "insight",
    entityId: id,
    before: { status: current.status },
    after: { status: "accepted", rationale: rationale.slice(0, 200) },
  });
  return { ok: true, insight: updated };
}

// The accepted risks for a scope, for the accepted-risks view and the report
// section. The estate sees every accepted risk; a client sees only those scoped to
// its own client entity or sites (never the estate's, never another client's).
export type AcceptedRisk = {
  id: string;
  title: string;
  severity: Severity;
  sourceAgent: string;
  rationale: string;
  acceptedBy: string | null;
  acceptedAt: Date | null;
};
export async function acceptedRisksForScope(
  orgId: string,
  scope: { kind: "estate" } | { kind: "client"; clientId: string; siteIds: string[] }
): Promise<AcceptedRisk[]> {
  const rows = await prisma.insight.findMany({
    where: {
      orgId,
      status: "accepted",
      ...(scope.kind === "client"
        ? {
            OR: [
              { entityType: "client", entityId: scope.clientId },
              { entityType: "site", entityId: { in: scope.siteIds.length ? scope.siteIds : ["__none__"] } },
            ],
          }
        : {}),
    },
    orderBy: { acceptedAt: "desc" },
    select: { id: true, title: true, severity: true, sourceAgent: true, acceptanceRationale: true, acceptedBy: true, acceptedAt: true },
  });
  return rows.map((r) => ({
    id: r.id,
    title: r.title,
    severity: r.severity,
    sourceAgent: r.sourceAgent,
    rationale: r.acceptanceRationale ?? "",
    acceptedBy: r.acceptedBy,
    acceptedAt: r.acceptedAt,
  }));
}

const NEXT: Record<InsightState, InsightState[]> = {
  open: ["acknowledged", "resolved", "accepted"],
  acknowledged: ["resolved", "open", "accepted"],
  resolved: [],
  accepted: ["open", "resolved"],
};

export async function transitionInsight(
  orgId: string,
  id: string,
  to: InsightState,
  actor: { actorType: ActorType; actorId?: string | null }
): Promise<Insight | null> {
  const current = await prisma.insight.findFirst({ where: { id, orgId } });
  if (!current) return null;
  if (current.status === to) return current;
  if (!NEXT[current.status].includes(to)) return current;

  const updated = await prisma.insight.update({
    where: { id: current.id },
    data: {
      status: to,
      resolvedAt: to === "resolved" ? new Date() : current.status === "resolved" ? null : current.resolvedAt,
    },
  });

  await recordAudit({
    orgId,
    actorType: actor.actorType,
    actorId: actor.actorId ?? null,
    action: `insight.${to}`,
    entityType: "insight",
    entityId: id,
    before: { status: current.status },
    after: { status: updated.status },
  });

  return updated;
}

export async function listInsights(
  orgId: string,
  opts: { statuses?: InsightState[]; limit?: number } = {}
) {
  const statuses = opts.statuses ?? ["open", "acknowledged", "resolved"];
  return prisma.insight.findMany({
    where: { orgId, status: { in: statuses } },
    orderBy: [{ status: "asc" }, { createdAt: "desc" }],
    take: opts.limit ?? 100,
  });
}

export async function openInsightCount(orgId: string) {
  return prisma.insight.count({
    where: { orgId, status: { in: ["open", "acknowledged"] } },
  });
}

// The open-insight count, broken down so the relationship between it and the
// posture-trend "open findings" count is legible. Classified by TYPE, not author: a
// finding is a real security finding (a measured risk/weakness), regardless of who
// authored it, so an Argus-authored risk stays a finding (it is not bucketed as an
// initiative). An initiative is anything that is not a security finding: operational
// workflow items and Argus-authored recommendations (proposed actions). This makes
// the "findings" count equal the posture-trend open-findings (the same
// security-finding definition) and the alert population a subset of findings. The
// total is unchanged; this only explains it.
export type InsightBreakdown = { total: number; findings: number; initiatives: number };
type InsightRow = { title: string; recommendation?: string | null; sourceAgent: string; entityType: string };

// Pure classifier, shared by the estate and client surfaces. Estate findings match
// the report's rawFindings (security findings); the client report additionally
// excludes host-linkage findings (estate-context only), so a client passes
// excludeHostLinkage to keep the breakdown aligned with its own posture trend.
export function insightBreakdownFromRows(rows: InsightRow[], opts: { excludeHostLinkage?: boolean } = {}): InsightBreakdown {
  const findings = rows.filter((r) => isSecurityFinding(r) && !(opts.excludeHostLinkage && isHostLinkageFinding(r))).length;
  return { total: rows.length, findings, initiatives: rows.length - findings };
}

export async function openInsightBreakdown(orgId: string): Promise<InsightBreakdown> {
  const rows = await prisma.insight.findMany({
    where: { orgId, status: { in: ["open", "acknowledged"] } },
    select: { title: true, recommendation: true, sourceAgent: true, entityType: true },
  });
  return insightBreakdownFromRows(rows);
}

// Render the breakdown as a compact annotation, e.g. "11 findings, 1 initiative".
// When there are no initiatives, render just the findings (no awkward "0 initiative").
export function insightBreakdownLabel(b: InsightBreakdown): string {
  const f = `${b.findings} finding${b.findings === 1 ? "" : "s"}`;
  if (b.initiatives === 0) return f;
  return `${f}, ${b.initiatives} initiative${b.initiatives === 1 ? "" : "s"}`;
}

export async function topInsights(orgId: string, limit = 6) {
  const order: Severity[] = ["critical", "high", "medium", "low", "info"];
  const open = await prisma.insight.findMany({
    where: { orgId, status: { in: ["open", "acknowledged"] } },
    take: 50,
    orderBy: { createdAt: "desc" },
  });
  return open
    .sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity))
    .slice(0, limit);
}

export async function insightsForEntity(orgId: string, entityType: string, entityId: string) {
  return prisma.insight.findMany({
    where: { orgId, entityType, entityId, status: { in: ["open", "acknowledged"] } },
    orderBy: { createdAt: "desc" },
  });
}

// Open insights scoped to one client: the client record itself plus all of its
// sites. Used by the client (external assessment) dashboard so a client view
// never shows estate or other-client findings.
export async function insightsForClient(orgId: string, clientId: string, siteIds: string[]) {
  // Phase D0 (enabling, additive + inert): a client's findings ALSO include findings attributed to one of
  // its own AssetRecords (entityType "asset-record"), scoped by AssetRecord.clientId exactly as site
  // findings are scoped by the client's site ids. Client-boundary-safe (only this client's assets). Nothing
  // emits asset-record findings yet, so this OR clause matches nothing today and the result is byte-
  // identical; it is wired now so a later sub-phase can attribute a finding to an asset and have it scope.
  const assetRecords = await prisma.assetRecord.findMany({ where: { orgId, clientId }, select: { id: true } });
  const assetIds = assetRecords.map((a) => a.id);
  return prisma.insight.findMany({
    where: {
      orgId,
      status: { in: ["open", "acknowledged"] },
      OR: [
        { entityType: "client", entityId: clientId },
        { entityType: "site", entityId: { in: siteIds.length ? siteIds : ["__none__"] } },
        { entityType: "asset-record", entityId: { in: assetIds.length ? assetIds : ["__none__"] } },
      ],
    },
    orderBy: { createdAt: "desc" },
  });
}

// Resolve open insights that a newer, real signal has superseded (for example
// stale onboarding insights once a client gains a site, or a prior sweep's
// platform snapshot). Returns how many were closed. Audited as one entry.
export async function supersedeOpenInsights(
  orgId: string,
  where: { sourceAgent?: string; entityType?: string; entityId?: string; titleContains?: string; createdBefore?: Date; ids?: string[] },
  reason: string
): Promise<number> {
  // Find the matching open insights first so their linked approvals can be
  // dismissed too. Clears already-open items from prior sweeps, not only future.
  const matching = await prisma.insight.findMany({
    where: {
      orgId,
      status: { in: ["open", "acknowledged"] },
      ...(where.ids ? { id: { in: where.ids } } : {}),
      ...(where.sourceAgent ? { sourceAgent: where.sourceAgent } : {}),
      ...(where.entityType ? { entityType: where.entityType } : {}),
      ...(where.entityId ? { entityId: where.entityId } : {}),
      ...(where.titleContains ? { title: { contains: where.titleContains } } : {}),
      ...(where.createdBefore ? { createdAt: { lt: where.createdBefore } } : {}),
    },
    select: { id: true },
  });
  if (matching.length === 0) return 0;
  const ids = matching.map((m) => m.id);

  await prisma.insight.updateMany({
    where: { id: { in: ids } },
    data: { status: "resolved", resolvedAt: new Date() },
  });

  // Dismiss any open approvals raised from these insights so a superseded finding
  // never lingers as a stale, contradictory item in the approvals queue.
  await prisma.initiative.updateMany({
    where: { orgId, insightId: { in: ids }, status: { in: ["pending", "approved", "executing"] } },
    data: { status: "dismissed", decidedBy: "argus-coherence", decidedAt: new Date() },
  });

  await recordAudit({
    orgId,
    actorType: "argus",
    action: "insight.superseded",
    entityType: where.entityType ?? "insight",
    entityId: where.entityId ?? "many",
    after: { count: ids.length, reason },
  });
  return ids.length;
}

// ---- Hard coherence invariant ----------------------------------------------
// A code-enforced guard (not a model prompt) that suppresses and supersedes open
// findings which contradict the current real state, before findings are recorded
// or displayed. It resolves already-open contradictions, not only future ones,
// and dismisses their linked approvals. Idempotent: a no-op once nothing
// contradicts.

// Contradiction patterns. Each is deliberately narrow so it only catches the
// state-contradicting phrasing, never a real technical finding.
const NO_SITES_RE =
  /\bno sites?\b|has no site|without (any )?sites?|no registered site|no web propert|add (and configure )?sites?|configure sites|empty client|no sites? (configured|set up|added)/i;
// Site onboarding / coverage filler ("add/onboard a site", "verify and document site
// coverage", "needs a site"). Auto-cleared for a client that already has a VERIFIED,
// SCANNED site: its coverage is settled, so the ask is stale. Real graded findings never
// match (they carry no "site coverage" / "needs a site" framing).
const ONBOARD_COVERAGE_RE =
  /\b(add|onboard)\b[^.]{0,48}\bsites?\b|\b(verify|document|maintain|confirm|review|establish|ensure)\b[^.]{0,48}\bsite (coverage|onboarding|inventory)\b|\bsite coverage\b|\bneeds? (a |at least one )?site\b/i;
// "no/unknown TLS info" only. Real TLS findings ("weak TLS protocol", "chain is
// not trusted") use different wording and must never be dropped.
const TLS_UNKNOWN_RE =
  /no tls (info|data|grade)|tls (info|grade) (unknown|not (available|known|assessed))|transport not assessed|no (transport|certificate) (info|data)|tls (state )?unknown/i;
// Generic, low-signal platitudes not tied to a real technical signal in our data.
// These are observations about the shape of the estate, not security findings.
const GENERIC_RE =
  /single (location|region|point|active site|site\b)|depends on (a |the )?single|no redundancy|lacks redundancy|single point of failure|geographic(al)? redundancy|no visible protective controls|without (any )?(visible )?protective controls/i;
// Host-not-linked phrasing, dropped only for sites that resolve to estate infra.
const HOST_UNLINKED_RE =
  /not linked to a host|no (assigned )?host|host (posture )?not assessed|host (is )?unverifiable|unverifiable host|no host (connected|assigned)/i;
// The host-absence / monitoring-absence family. For an external posture
// assessment the absence of host telemetry, monitoring, documented controls or a
// configured host is an honest n/a (the host panel reports "Layer 2 not
// connected"), not a risk, so this whole class never stands as a finding or
// floods the approvals stream. This coherence matcher is the backstop that drops
// any such item from the open set and dismisses its approval; it stays narrow to
// the distinctive speculative phrasing so a real external finding is never caught.
const NO_TELEMETRY_RE =
  /no (security |host |active )?telemetry|host telemetry (is )?(not|un)|\bunmonitored\b|no (active |security |continuous )?monitoring|security monitoring (is )?(not|absent|missing|unavailable)|posture cannot be confirmed|(may be|appears?(?: to be)?) unprotected|no (documented |visible )?(security )?(protections?|controls?)\b|no security controls visible|no host (configured|assigned|connected|on record)|verify\b[^.]{0,40}\bbaseline\b|establish\b[^.]{0,40}\bbaseline\b/i;

// The full speculative family used to suppress these at GENERATION time (before a
// reasoning-pass insight or its approval is ever created). It adds the empty
// client / zero-sites framing to the coherence matcher above; a brand-new client
// with no sites is an onboarding state, not an external security finding, so the
// reasoning layer never raises it as a pending proposal. Real graded external
// findings (TLS, headers, DNS, email, attack surface) never match.
const SPECULATIVE_HOST_ABSENCE_RE = new RegExp(
  NO_TELEMETRY_RE.source + "|empty client|client (has|with) (no|zero) (registered )?sites?|(no|zero) (registered )?sites? (yet|on record|configured|under)|has no sites",
  "i"
);

export function isSpeculativeHostAbsence(title: string, recommendation?: string | null): boolean {
  return SPECULATIVE_HOST_ABSENCE_RE.test(`${title} ${recommendation ?? ""}`);
}

// "Confirm / verify / no information about X" phrasing. When X is a Layer 1 check
// that we have already MEASURED for the domain, the ask is redundant and is
// superseded: we do not tell the operator to confirm what we have measured.
const CONFIRM_RE = /\b(confirm|verify|validate|ensure|check that|review|establish)\b/i;
const NOINFO_RE =
  /no (information|evidence|data) (about|of|on|regarding)|does not (confirm|show|indicate|include)|state (does not|cannot|fails to) (confirm|show|indicate)|supplied state contains no|without (confirming|evidence of)/i;
// A check keyword in a finding -> the Layer 1 measurement kind that satisfies it.
const CHECK_KEYWORDS: { re: RegExp; kind: "tls" | "headers" | "email" | "dns" }[] = [
  { re: /\btls\b|\bhttps\b|certificate|\bssl\b|transport|http traffic|redirect/i, kind: "tls" },
  { re: /\bheaders?\b|\bhsts\b|\bcsp\b|content-security|x-frame/i, kind: "headers" },
  { re: /\bdmarc\b|\bspf\b|\bdkim\b|email auth/i, kind: "email" },
  { re: /\bdnssec\b|\bdns\b|\bcaa\b/i, kind: "dns" },
];

// The Layer 1 checks a posture payload has actually measured (a real grade, not
// "?" or absent). Used to supersede "confirm X" findings about a measured check.
function measuredKinds(payload: Record<string, unknown> | null): Set<string> {
  const kinds = new Set<string>();
  if (!payload) return kinds;
  const graded = (block: unknown): boolean => {
    if (!block || typeof block !== "object") return false;
    const g = (block as Record<string, unknown>).grade;
    return typeof g === "string" && g.length > 0 && g !== "?";
  };
  if (graded(payload.headers)) kinds.add("headers");
  if (graded(payload.tls)) kinds.add("tls");
  if (graded(payload.email)) kinds.add("email");
  if (graded(payload.dns)) kinds.add("dns");
  return kinds;
}

export async function enforceFindingCoherence(
  orgId: string,
  opts: { estateHostedSiteIds?: string[] } = {}
): Promise<number> {
  const estateHosted = new Set(opts.estateHostedSiteIds ?? []);

  const [clientsWithSites, siteRows, postureEvents, open] = await Promise.all([
    prisma.client.findMany({ where: { orgId, sites: { some: {} } }, select: { id: true, name: true } }),
    prisma.site.findMany({ where: { orgId }, include: { domain: true } }),
    prisma.event.findMany({
      where: { orgId, source: "site-posture", type: "posture.checked" },
      orderBy: { createdAt: "desc" },
      select: { entityId: true, payload: true },
    }),
    prisma.insight.findMany({
      where: { orgId, status: { in: ["open", "acknowledged"] } },
      select: { id: true, title: true, recommendation: true, entityType: true, entityId: true },
    }),
  ]);

  const clientWithSitesIds = new Set(clientsWithSites.map((c) => c.id));
  const clientWithSitesNames = clientsWithSites.map((c) => c.name.toLowerCase()).filter(Boolean);

  // Clients with at least one VERIFIED, SCANNED site: a site whose domain passed the
  // authorization gate and has a recorded posture scan. Their onboarding/coverage is
  // settled, so any "needs a site" / "verify site coverage" ask is auto-cleared.
  const scannedSiteIds = new Set(postureEvents.map((e) => e.entityId));
  const verifiedScannedClientIds = new Set<string>();
  for (const s of siteRows) {
    if (s.clientId && s.domain && isDomainScannable(s.domain) && scannedSiteIds.has(s.id)) verifiedScannedClientIds.add(s.clientId);
  }
  const verifiedScannedClientNames = clientsWithSites.filter((c) => verifiedScannedClientIds.has(c.id)).map((c) => c.name.toLowerCase()).filter(Boolean);

  const hostOf = (id: string) => {
    const s = siteRows.find((r) => r.id === id);
    return s?.domain?.name?.split(":")[0].trim().toLowerCase() ?? null;
  };

  // From the latest posture scan per site: which Layer 1 checks are measured, keyed
  // by site and by host. A measured TLS grade is what supersedes "TLS unknown".
  const gradedSiteIds = new Set<string>();
  const measuredBySite = new Map<string, Set<string>>();
  const measuredByHost = new Map<string, Set<string>>();
  const seen = new Set<string>();
  for (const e of postureEvents) {
    if (seen.has(e.entityId)) continue;
    seen.add(e.entityId);
    const p = e.payload as Record<string, unknown> | null;
    const kinds = measuredKinds(p);
    measuredBySite.set(e.entityId, kinds);
    const h = hostOf(e.entityId);
    if (h) measuredByHost.set(h, kinds);
    if (kinds.has("tls")) gradedSiteIds.add(e.entityId);
  }
  const gradedHosts = [...gradedSiteIds].map(hostOf).filter((h): h is string => Boolean(h));
  const estateHosts = [...estateHosted].map(hostOf).filter((h): h is string => Boolean(h));

  const drop: string[] = [];
  for (const i of open) {
    const text = `${i.title} ${i.recommendation ?? ""}`.toLowerCase();
    const mentions = (names: string[]) => names.some((n) => n && text.includes(n));

    // 1) "no sites" / "add sites" / "empty client" for a client that has sites.
    if (NO_SITES_RE.test(text)) {
      const refClientWithSites =
        (i.entityType === "client" && clientWithSitesIds.has(i.entityId)) || mentions(clientWithSitesNames);
      if (refClientWithSites) {
        drop.push(i.id);
        continue;
      }
    }
    // 1b) "needs a site" / "verify and document site coverage" onboarding filler for a
    // client that already has a verified, scanned site. Its coverage is settled, so the
    // ask is stale and auto-cleared (and its approval dismissed).
    if (ONBOARD_COVERAGE_RE.test(text)) {
      const refSettled = (i.entityType === "client" && verifiedScannedClientIds.has(i.entityId)) || mentions(verifiedScannedClientNames);
      if (refSettled) {
        drop.push(i.id);
        continue;
      }
    }
    // 2) "no/unknown TLS info" for a site that already has a real TLS grade.
    if (TLS_UNKNOWN_RE.test(text)) {
      const refGraded = (i.entityType === "site" && gradedSiteIds.has(i.entityId)) || mentions(gradedHosts);
      if (refGraded) {
        drop.push(i.id);
        continue;
      }
    }
    // 3) Generic low-signal redundancy platitudes, never tied to a real signal.
    if (GENERIC_RE.test(text)) {
      drop.push(i.id);
      continue;
    }
    // 3b) Alarmist host-telemetry-absence framing. The Layer 2 absence is an
    // honest n/a (the host panel reports "Layer 2 not connected"), not a HIGH
    // external risk, so it never inflates the queue, counts, report or deck.
    if (NO_TELEMETRY_RE.test(text)) {
      drop.push(i.id);
      continue;
    }
    // 4) "host not linked / unverifiable" for a site that resolves to estate infra.
    if (HOST_UNLINKED_RE.test(text)) {
      const refEstate = (i.entityType === "site" && estateHosted.has(i.entityId)) || mentions(estateHosts);
      if (refEstate) {
        drop.push(i.id);
        continue;
      }
    }
    // 5) "confirm / verify / no info about X" where X is already MEASURED in
    // Layer 1 for this domain. We never ask the operator to confirm what we have
    // measured (for example "confirm TLS" once a real TLS grade exists).
    if (CONFIRM_RE.test(text) || NOINFO_RE.test(text)) {
      const kinds = CHECK_KEYWORDS.filter((c) => c.re.test(text)).map((c) => c.kind);
      if (kinds.length) {
        const dom = domainIn(text);
        const measured =
          (i.entityType === "site" ? measuredBySite.get(i.entityId) : null) ?? (dom ? measuredByHost.get(dom) : null);
        if (measured && kinds.some((k) => measured.has(k))) {
          drop.push(i.id);
          continue;
        }
      }
    }
  }

  if (drop.length === 0) return 0;

  await prisma.insight.updateMany({
    where: { id: { in: drop } },
    data: { status: "resolved", resolvedAt: new Date() },
  });
  // Dismiss any open approvals raised from these contradictory findings.
  await prisma.initiative.updateMany({
    where: { orgId, insightId: { in: drop }, status: { in: ["pending", "approved", "executing"] } },
    data: { status: "dismissed", decidedBy: "argus-coherence", decidedAt: new Date() },
  });
  await recordAudit({
    orgId,
    actorType: "argus",
    action: "insight.superseded",
    entityType: "insight",
    entityId: "many",
    after: { count: drop.length, reason: "coherence invariant: contradicts current state" },
  });
  return drop.length;
}

// ---- One consistent agent label --------------------------------------------
// The reasoning layer is recorded as "argus-core" internally; surfaces call it
// "argus". Normalize to one user-facing label so a finding and its approval never
// read as two different sources.
export function agentLabel(s: string | null | undefined): string {
  if (!s) return "argus";
  return s === "argus-core" ? "argus" : s;
}

// ---- Near-duplicate collapse ------------------------------------------------
// Each sweep re-generates findings, which would otherwise stack near-duplicates
// of the same subject and issue (for example "site has no assigned host" and
// "hosting posture cannot be verified" for the same site). We collapse them to
// one open finding so the open count reflects current distinct state, not a
// running total. Matching is semantic (subject + issue kind), not exact string.

// The host/domain mentioned in a string, if any (e.g. "korrith.com").
function domainIn(text: string): string | null {
  const m = text.toLowerCase().match(/\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b/);
  return m ? m[0] : null;
}

type IssueKind = "host" | "tls" | "headers" | "cert" | "dns" | "email" | "no-sites" | "domain" | "other";
function issueKind(text: string): IssueKind {
  const t = text.toLowerCase();
  if (/host|hosting posture|assigned host|unverifiable|host agent|infrastructure/.test(t)) return "host";
  if (/\btls\b|https|certificate chain|chain is not trusted|transport|\bssl\b|enforcement/.test(t)) return "tls";
  if (/header|\bhsts\b|\bcsp\b|x-frame|content-security/.test(t)) return "headers";
  if (/certificate expir|cert expir|expires|renew|expiry/.test(t)) return "cert";
  if (/dnssec|\bdns\b/.test(t)) return "dns";
  if (/dmarc|\bspf\b|\bdkim\b|email/.test(t)) return "email";
  if (NO_SITES_RE.test(t)) return "no-sites";
  if (/no domain|without a domain|add a domain/.test(t)) return "domain";
  return "other";
}

// A stable subject key for a finding: the host it concerns when one is named or
// derivable from its site, otherwise its entity. Lets two findings about the same
// site collapse even when only one names the domain.
function subjectKey(
  i: { title: string; recommendation?: string | null; entityType: string; entityId: string },
  hostOf: (id: string) => string | null,
  // Phase D0 (inert): resolve a WEBSITE asset-record finding to its linked site's host, so it groups with
  // that site exactly as a site finding does. Optional; default undefined keeps every existing type's key
  // byte-identical (the asset-record branch only adds a case, never alters the site/client/platform paths).
  assetHostOf?: (id: string) => string | null
): string {
  const named = domainIn(`${i.title} ${i.recommendation ?? ""}`);
  const host =
    named ??
    (i.entityType === "site" ? hostOf(i.entityId) : i.entityType === "asset-record" ? assetHostOf?.(i.entityId) ?? null : null);
  return host ? `d:${host}` : `${i.entityType}:${i.entityId}`;
}

// Collapse open argus findings that share a subject and issue kind to one (the
// oldest, so any approval already raised from it is preserved). Resolves the
// rest and dismisses their linked approvals. Returns how many were collapsed.
export async function collapseDuplicateInsights(orgId: string): Promise<number> {
  const [siteRows, open] = await Promise.all([
    prisma.site.findMany({ where: { orgId }, include: { domain: true } }),
    prisma.insight.findMany({
      where: { orgId, sourceAgent: { in: ["argus-core", "argus"] }, status: { in: ["open", "acknowledged"] } },
      orderBy: { createdAt: "asc" },
      select: { id: true, title: true, recommendation: true, entityType: true, entityId: true },
    }),
  ]);
  const hostOf = (id: string) => {
    const s = siteRows.find((r) => r.id === id);
    return s?.domain?.name?.split(":")[0].trim().toLowerCase() ?? null;
  };
  // Phase D0 (inert): a website asset-record finding resolves to its linked site's host so it collapses
  // with that site. collapseDuplicateInsights only processes Argus findings, which are not asset-record
  // attributed today, so this resolves nothing in practice; it is wired for a later sub-phase.
  const websiteAssets = await prisma.assetRecord.findMany({ where: { orgId, type: "website", sourceSiteId: { not: null } }, select: { id: true, sourceSiteId: true } });
  const siteIdByAsset = new Map(websiteAssets.map((a) => [a.id, a.sourceSiteId]));
  const assetHostOf = (id: string) => {
    const siteId = siteIdByAsset.get(id);
    return siteId ? hostOf(siteId) : null;
  };
  const seen = new Set<string>();
  const drop: string[] = [];
  for (const i of open) {
    const key = `${subjectKey(i, hostOf, assetHostOf)}|${issueKind(`${i.title} ${i.recommendation ?? ""}`)}`;
    if (seen.has(key)) drop.push(i.id);
    else seen.add(key);
  }
  if (drop.length === 0) return 0;

  await prisma.insight.updateMany({ where: { id: { in: drop } }, data: { status: "resolved", resolvedAt: new Date() } });
  await prisma.initiative.updateMany({
    where: { orgId, insightId: { in: drop }, status: { in: ["pending", "approved", "executing"] } },
    data: { status: "dismissed", decidedBy: "argus-coherence", decidedAt: new Date() },
  });
  await recordAudit({
    orgId,
    actorType: "argus",
    action: "insight.superseded",
    entityType: "insight",
    entityId: "many",
    after: { count: drop.length, reason: "collapsed near-duplicate findings (same subject and issue)" },
  });
  return drop.length;
}

// An argus-core "roll-up" finding that merely restates issues already covered by
// the more specific per-site findings (for example "Add DMARC and DNSSEC to
// korrith.com", which duplicates the real email and DNS findings) is reconciled
// into those findings rather than listed alongside them. We supersede an
// argus-core finding when every Layer 1 check kind it references is already
// covered by a more specific (non-argus) open finding for the same domain (or,
// when the roll-up names no domain, anywhere in scope). Findings that reference a
// kind not covered specifically, or no Layer 1 kind at all (host, onboarding),
// are kept. Returns how many were collapsed.
export async function collapseAggregateInsights(orgId: string): Promise<number> {
  const [siteRows, open] = await Promise.all([
    prisma.site.findMany({ where: { orgId }, include: { domain: true } }),
    prisma.insight.findMany({
      where: { orgId, status: { in: ["open", "acknowledged"] } },
      orderBy: { createdAt: "asc" },
      select: { id: true, title: true, recommendation: true, sourceAgent: true, entityType: true, entityId: true },
    }),
  ]);
  const isArgus = (s: string) => s === "argus-core" || s === "argus";
  const kindsOf = (text: string): string[] => CHECK_KEYWORDS.filter((c) => c.re.test(text)).map((c) => c.kind);
  const siteDomain = (id: string) => siteRows.find((s) => s.id === id)?.domain?.name?.split(":")[0].trim().toLowerCase() ?? null;
  // The domains a finding concerns: any named in its text, plus its own site's
  // domain (so a finding whose title omits the host is still attributed to it).
  const domainsOf = (i: { title: string; recommendation?: string | null; entityType: string; entityId: string }): string[] => {
    const out = new Set<string>();
    const named = domainIn(`${i.title} ${i.recommendation ?? ""}`);
    if (named) out.add(named);
    if (i.entityType === "site") {
      const d = siteDomain(i.entityId);
      if (d) out.add(d);
    }
    return [...out];
  };

  // Kinds covered by the specific (non-argus) findings, keyed by domain and global.
  const coveredByDomain = new Map<string, Set<string>>();
  const coveredGlobal = new Set<string>();
  for (const i of open) {
    if (isArgus(i.sourceAgent)) continue;
    const kinds = kindsOf(`${i.title} ${i.recommendation ?? ""}`);
    if (!kinds.length) continue;
    const doms = domainsOf(i);
    for (const k of kinds) {
      coveredGlobal.add(k);
      for (const d of doms) {
        if (!coveredByDomain.has(d)) coveredByDomain.set(d, new Set());
        coveredByDomain.get(d)!.add(k);
      }
    }
  }

  const drop: string[] = [];
  for (const i of open) {
    if (!isArgus(i.sourceAgent)) continue;
    const kinds = kindsOf(`${i.title} ${i.recommendation ?? ""}`);
    if (!kinds.length) continue; // not a Layer 1 roll-up (host, onboarding, etc.)
    const doms = domainsOf(i);
    // Covered if every referenced kind is covered for one of the finding's domains
    // (the precise case), or, when the roll-up is not tied to a covered domain,
    // covered specifically somewhere in scope.
    const byDom = new Set<string>();
    for (const d of doms) for (const k of coveredByDomain.get(d) ?? []) byDom.add(k);
    const covered = doms.length && doms.some((d) => coveredByDomain.has(d)) ? byDom : coveredGlobal;
    if (kinds.every((k) => covered.has(k))) drop.push(i.id);
  }
  if (drop.length === 0) return 0;

  await prisma.insight.updateMany({ where: { id: { in: drop } }, data: { status: "resolved", resolvedAt: new Date() } });
  await prisma.initiative.updateMany({
    where: { orgId, insightId: { in: drop }, status: { in: ["pending", "approved", "executing"] } },
    data: { status: "dismissed", decidedBy: "argus-coherence", decidedAt: new Date() },
  });
  await recordAudit({
    orgId,
    actorType: "argus",
    action: "insight.superseded",
    entityType: "insight",
    entityId: "many",
    after: { count: drop.length, reason: "reconciled roll-up finding into the specific findings it restates" },
  });
  return drop.length;
}

// Collapse duplicate open approvals (same subject and issue) to one, keeping the
// oldest. Dismisses the rest as auto-resolved/superseded (decidedBy marker), so a
// finding that produced the same proposed action several times shows once.
export async function collapseDuplicateInitiatives(orgId: string): Promise<number> {
  const open = await prisma.initiative.findMany({
    where: { orgId, status: { in: ["pending", "approved", "executing"] } },
    orderBy: { createdAt: "asc" },
    select: { id: true, title: true, proposedAction: true },
  });
  const seen = new Set<string>();
  const drop: string[] = [];
  for (const i of open) {
    const text = `${i.title} ${i.proposedAction}`;
    const named = domainIn(text);
    const subject = named ? `d:${named}` : `t:${i.title.toLowerCase().slice(0, 40)}`;
    const key = `${subject}|${issueKind(text)}`;
    if (seen.has(key)) drop.push(i.id);
    else seen.add(key);
  }
  if (drop.length === 0) return 0;
  await prisma.initiative.updateMany({
    where: { id: { in: drop } },
    data: { status: "dismissed", decidedBy: "argus-coherence", decidedAt: new Date() },
  });
  await recordAudit({
    orgId,
    actorType: "argus",
    action: "initiative.dismissed",
    entityType: "initiative",
    entityId: "many",
    after: { count: drop.length, reason: "collapsed duplicate approvals (same subject and issue)" },
  });
  return drop.length;
}

// Consolidate identical findings that share the same domain across DIFFERENT site
// rows (for example seven site rows for skinnyspiritz.com, each raising the same
// "security headers grade F" finding) into one. The site-posture finding titles
// carry the host, so an identical finding for the same client and domain is a
// true duplicate: we keep the oldest (preserving any approval raised from it) and
// resolve the rest. Keyed by (client, domain, exact finding) so distinct findings
// for a domain, and the same domain under a different client, are never merged.
// Returns how many were collapsed.
export async function collapseDomainDuplicates(orgId: string): Promise<number> {
  const [siteRows, open] = await Promise.all([
    prisma.site.findMany({ where: { orgId }, include: { domain: true } }),
    prisma.insight.findMany({
      where: { orgId, status: { in: ["open", "acknowledged"] } },
      orderBy: { createdAt: "asc" },
      select: { id: true, title: true, recommendation: true, entityType: true, entityId: true },
    }),
  ]);
  const siteOf = (id: string) => siteRows.find((r) => r.id === id);
  const seen = new Set<string>();
  const drop: string[] = [];
  for (const i of open) {
    let key: string;
    if (i.entityType === "site") {
      const s = siteOf(i.entityId);
      const clientId = s?.clientId ?? "?";
      const domain = s?.domain?.name?.split(":")[0].trim().toLowerCase() ?? domainIn(`${i.title} ${i.recommendation ?? ""}`) ?? "?";
      key = `c:${clientId}|d:${domain}|${i.title.trim().toLowerCase()}`;
    } else {
      key = `${i.entityType}:${i.entityId}|${i.title.trim().toLowerCase()}`;
    }
    if (seen.has(key)) drop.push(i.id);
    else seen.add(key);
  }
  if (drop.length === 0) return 0;

  await prisma.insight.updateMany({ where: { id: { in: drop } }, data: { status: "resolved", resolvedAt: new Date() } });
  await prisma.initiative.updateMany({
    where: { orgId, insightId: { in: drop }, status: { in: ["pending", "approved", "executing"] } },
    data: { status: "dismissed", decidedBy: "argus-coherence", decidedAt: new Date() },
  });
  await recordAudit({
    orgId,
    actorType: "argus",
    action: "insight.superseded",
    entityType: "insight",
    entityId: "many",
    after: { count: drop.length, reason: "consolidated identical findings sharing a domain across duplicate site rows" },
  });
  return drop.length;
}

// A duplicate-sites finding (for example "Consolidate or verify site entries"
// citing several identical sites) must resolve when its condition no longer
// holds. After the 0009 collapse a client has at most one site per domain, and
// domain names are now globally unique so duplicates cannot recur, yet the finding
// raised before the collapse stays open and inflates the score and the report.
// For every client that currently has no duplicate site rows (the same domain on
// more than one site), supersede any open duplicate-sites finding so it drops out
// of the score, the findings index and the report, and does not regenerate.
const DUPLICATE_SITE_RE = /duplicate sites?|duplicated (site|entr)|consolidate (the |these |duplicate |entries|site)|identical sites?|verify site entries/i;

export async function supersedeStaleDuplicateSiteFindings(orgId: string): Promise<number> {
  const clients = await prisma.client.findMany({ where: { orgId }, select: { id: true } });
  let total = 0;
  for (const c of clients) {
    const sites = await prisma.site.findMany({ where: { orgId, clientId: c.id }, include: { domain: true } });
    const byName = new Map<string, number>();
    for (const s of sites) {
      const n = (s.domain?.name ?? "").split(":")[0].trim().toLowerCase();
      if (!n) continue;
      byName.set(n, (byName.get(n) ?? 0) + 1);
    }
    const stillHasDuplicates = [...byName.values()].some((v) => v > 1);
    if (stillHasDuplicates) continue; // the condition still holds; leave it open

    const open = await prisma.insight.findMany({
      where: { orgId, status: { in: ["open", "acknowledged"] }, entityType: "client", entityId: c.id },
      select: { id: true, title: true },
    });
    const stale = open.filter((i) => DUPLICATE_SITE_RE.test(i.title)).map((i) => i.id);
    if (stale.length === 0) continue;

    await prisma.insight.updateMany({ where: { id: { in: stale } }, data: { status: "resolved", resolvedAt: new Date() } });
    await prisma.initiative.updateMany({
      where: { orgId, insightId: { in: stale }, status: { in: ["pending", "approved", "executing"] } },
      data: { status: "dismissed", decidedBy: "argus-coherence", decidedAt: new Date() },
    });
    await recordAudit({
      orgId,
      actorType: "argus",
      action: "insight.superseded",
      entityType: "client",
      entityId: c.id,
      after: { count: stale.length, reason: "client no longer has duplicate site entries" },
    });
    total += stale.length;
  }
  return total;
}

// One reconciliation pass: enforce coherence, then collapse near-duplicate
// findings and approvals. Run before findings are recorded or displayed so the
// open count reflects current distinct state. Idempotent.
// Supersede an Argus reasoning initiative (an argus-core insight) whose grounding SOURCE finding(s) have
// all disappeared. A risk-class argus-core insight records the real open security findings it reasons over
// in derivedFrom (the grounding spine); when EVERY one of those is gone (resolved on a re-scan or removed
// by a documented suppression), the initiative's basis has fully evaporated, so it is a stale item that
// must not linger as if it were live (for example the "rotate the Dockerfile secrets" initiative after its
// config finding AVD-DS-0031 is suppressed). Superseding the insight also dismisses its linked approval.
// GROUNDED + HONEST: it fires ONLY on a real source-gone signal (a non-empty derivedFrom that now holds no
// open finding), never a fabricated supersede; an ungrounded insight (empty derivedFrom) is left untouched,
// and it moves no posture score (a supersede only changes status, not severity or the locked score).
export async function supersedeSourceGoneInitiatives(orgId: string): Promise<number> {
  const openCore = await prisma.insight.findMany({
    where: { orgId, sourceAgent: "argus-core", status: { in: ["open", "acknowledged"] } },
    select: { id: true, derivedFrom: true },
  });
  const grounded = openCore.filter((i) => i.derivedFrom.length > 0);
  if (grounded.length === 0) return 0;
  const allSourceIds = [...new Set(grounded.flatMap((i) => i.derivedFrom))];
  const stillOpen = new Set(
    (await prisma.insight.findMany({ where: { orgId, id: { in: allSourceIds }, status: { in: ["open", "acknowledged"] } }, select: { id: true } })).map((r) => r.id)
  );
  const goneIds = grounded.filter((i) => i.derivedFrom.every((sid) => !stillOpen.has(sid))).map((i) => i.id);
  if (goneIds.length === 0) return 0;
  return supersedeOpenInsights(orgId, { sourceAgent: "argus-core", ids: goneIds }, "superseded: the source finding(s) this initiative was grounded in are gone (resolved or suppressed)");
}

export async function reconcileFindings(
  orgId: string,
  opts: { estateHostedSiteIds?: string[] } = {}
): Promise<number> {
  const a = await enforceFindingCoherence(orgId, opts);
  const b = await collapseDuplicateInsights(orgId);
  // Reconcile roll-up findings into the specific findings they restate, so the
  // estate page and the report never list both the aggregate and its parts.
  const agg = await collapseAggregateInsights(orgId);
  // Consolidate identical findings that share a domain across duplicate site rows.
  const dom = await collapseDomainDuplicates(orgId);
  // Resolve any duplicate-sites finding whose condition no longer holds.
  const dup = await supersedeStaleDuplicateSiteFindings(orgId);
  const c = await collapseDuplicateInitiatives(orgId);
  // Supersede any Argus initiative whose grounding source finding is gone (e.g. a now-suppressed config
  // finding), so a stale initiative cannot linger after its finding is removed. Runs in EVERY sweep path
  // (estate and each client), so it does not depend on the reasoning model re-running.
  const sg = await supersedeSourceGoneInitiatives(orgId);
  return a + b + agg + dom + dup + c + sg;
}

// Severity to watchfloor target color and to insight stream kind. Blue stays
// agent and watch, red and amber and green are status, per the design tokens.
export type WatchColor = "red" | "amber" | "blue" | "green";

export function severityColor(s: Severity): WatchColor {
  if (s === "critical" || s === "high") return "red";
  if (s === "medium") return "amber";
  if (s === "low") return "blue";
  return "green";
}

export function severityKind(s: Severity): string {
  if (s === "critical" || s === "high") return "risk";
  if (s === "medium") return "warning";
  if (s === "low") return "action";
  return "signal";
}
