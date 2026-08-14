import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { buildArgusContext, type ArgusContext, type ArgusFinding } from "@/lib/argus/context";
import { resolveTarget } from "@/lib/agents/safe-validation";

/*
 * News bridge: connect the external News feed to the internal estate so that when the outside world
 * starts exploiting something the client ACTUALLY HAS, Argus raises a grounded "act now" signal
 * BEFORE it lands. It COMPOSES buildArgusContext (the client's real inventory and confirmed
 * exposures) and the stored NewsItem set; it reasons only and walks/runs nothing.
 *
 * GROUNDING is load-bearing: a bridge match exists ONLY when there is a REAL identifier in BOTH a
 * stored news item AND a real finding in the client's own inventory or exposure: a CVE id that
 * appears in both; a named component/plugin/vendor/product the client genuinely runs that the news
 * item names; or a threat-actor technique that maps to a CONFIRMED exposure class already present.
 * Fuzzy or topical similarity alone is NOT a match and is discarded. Every match cites BOTH the
 * matched finding AND the news item (derivedFrom). Honest-empty when there is no real match, which is
 * the common, correct state: urgency is never manufactured.
 */

export type BridgeMatchKind = "cve" | "component" | "ttp";
export type BridgeMatch = {
  id: string;
  findingId: string;
  findingTitle: string;
  severity: Severity;
  host: string;
  matchKind: BridgeMatchKind;
  matchedOn: string; // the exact shared identifier (a CVE id or a product/technique token)
  news: { id: string; title: string; sourceName: string; sourceUrl: string; publishedAt: Date; category: string };
  explanation: string;
  derivedFrom: string[]; // [findingId, "news:<id>"] - cites BOTH sources
};

const CVE_RE = /CVE-\d{4}-\d{4,7}/gi;

// Named software/vendors that, when present in BOTH a finding and a news item, are a real match (the
// client genuinely runs the thing the world is exploiting). Distinctive identifiers only, never
// generic security vocabulary, so a topical overlap can never masquerade as a match.
const KNOWN_PRODUCTS = new Set([
  "wordpress", "woocommerce", "drupal", "joomla", "magento", "openssl", "openssh", "apache", "nginx",
  "tomcat", "log4j", "log4shell", "exim", "citrix", "netscaler", "fortinet", "fortios", "fortigate",
  "pulse", "vmware", "vcenter", "esxi", "exchange", "sharepoint", "confluence", "jira", "gitlab",
  "jenkins", "struts", "spring", "spring4shell", "elasticsearch", "mongodb", "postgresql", "mysql",
  "mariadb", "redis", "memcached", "php", "phpmyadmin", "nodejs", "curl", "sudo", "polkit", "samba",
  "openvpn", "wireguard", "rdp", "cisco", "ivanti", "moveit", "proxyshell", "proxylogon", "printnightmare",
]);

// Threat-actor technique tokens that map to a CONFIRMED exposure class. A match here requires the
// finding to be confirmed_live (a real, validated foothold), never a mere mention.
const TECH_TOKENS = new Set(["rdp", "smb", "vpn", "ssh", "ftp", "telnet", "kerberos", "ldap", "winrm", "exchange", "citrix", "vcenter", "esxi", "moveit"]);

function extractCves(text: string): Set<string> {
  const out = new Set<string>();
  for (const m of text.matchAll(CVE_RE)) out.add(m[0].toUpperCase());
  return out;
}

// Distinctive product/component tokens: a known product name, or a versioned slug (a hyphenated
// token that carries a digit, e.g. a plugin slug with a version). Generic words never qualify.
function componentTokens(text: string): Set<string> {
  const out = new Set<string>();
  const tokens = text.toLowerCase().match(/[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*/g) ?? [];
  for (const tok of tokens) {
    if (KNOWN_PRODUCTS.has(tok)) out.add(tok);
    else if (/[.-]/.test(tok) && /\d/.test(tok) && tok.length >= 5) out.add(tok); // versioned slug
  }
  return out;
}

function techTokens(text: string): Set<string> {
  const out = new Set<string>();
  for (const tok of text.toLowerCase().match(/[a-z]+/g) ?? []) if (TECH_TOKENS.has(tok)) out.add(tok);
  return out;
}

function intersect(a: Set<string>, b: Set<string>): string[] {
  return [...a].filter((x) => b.has(x));
}

function findingText(f: ArgusFinding): string {
  return `${f.title} ${f.recommendation ?? ""}`;
}

// Match one finding against one news item on REAL identifiers only. Returns the match kind and the
// exact shared identifier, or null when there is no genuine identifier overlap (topical similarity is
// never a match). The ttp kind additionally requires the finding to be a confirmed exposure.
function matchOne(f: ArgusFinding, newsText: string, confirmed: boolean): { kind: BridgeMatchKind; on: string } | null {
  const ftext = findingText(f);
  const cve = intersect(extractCves(ftext), extractCves(newsText));
  if (cve.length) return { kind: "cve", on: cve[0] };
  const comp = intersect(componentTokens(ftext), componentTokens(newsText));
  if (comp.length) return { kind: "component", on: comp[0] };
  if (confirmed) {
    const tech = intersect(techTokens(ftext), techTokens(newsText));
    if (tech.length) return { kind: "ttp", on: tech[0] };
  }
  return null;
}

function explain(kind: BridgeMatchKind, on: string, f: ArgusFinding, host: string, newsTitle: string, register: "operator" | "client"): string {
  const where = host ? ` on ${host}` : "";
  if (register === "client") {
    if (kind === "cve") return `${on} is being talked about in the security news right now, and it is the same issue we already found${where}. That makes fixing this more urgent today than yesterday.`;
    if (kind === "component") return `The news names ${on}, which you actually run${where}. An external trend around something you have raises the urgency of fixing it now.`;
    return `Attackers in the news are targeting ${on}, which is a confirmed weak point${where}. This is worth acting on before it reaches you.`;
  }
  if (kind === "cve") return `External activity references ${on}, the exact CVE behind this finding${where}. Real-world attention on a CVE you carry sharply raises its priority. Act pre-emptively.`;
  if (kind === "component") return `The news names ${on}, a component this estate genuinely runs${where} (per this finding). An externally active trend on a component you have is the highest-priority anticipation.`;
  return `A threat-actor technique in the news maps to ${on}, a CONFIRMED exposure class present${where}. Confirmed foothold plus external activity: act now.`;
}

// Find the grounded "act now" matches between the stored news and the scope's real inventory and
// exposures. One card per matched finding (its most recent matching news item). Client-boundary-safe:
// the scope's context only contains that client's own findings, so an estate-only match never appears
// for a client. Honest-empty when there is no real identifier overlap.
export async function matchNewsToEstate(orgId: string, scope: ActiveScope, opts: { context?: ArgusContext; now?: Date } = {}): Promise<BridgeMatch[]> {
  const ctx = opts.context ?? (await buildArgusContext(orgId, scope));
  const register = ctx.scope === "client" ? "client" : "operator";
  // Security findings only; operational/onboarding items are never an external-threat surface.
  const findings = ctx.findings.filter((f) => f.security);
  if (findings.length === 0) return [];

  const news = await prisma.newsItem.findMany({ orderBy: { publishedAt: "desc" }, take: 200 });
  if (news.length === 0) return [];

  // Confirmed exposure ids in scope (for the ttp kind), intersected with the scope's own findings.
  const confirmedRows = await prisma.insight.findMany({ where: { orgId, validationStatus: "confirmed_live" }, select: { id: true } });
  const confirmedIds = new Set(confirmedRows.map((r) => r.id).filter((id) => ctx.findingIds.has(id)));

  const matches: BridgeMatch[] = [];
  for (const f of findings) {
    let best: { news: (typeof news)[number]; kind: BridgeMatchKind; on: string } | null = null;
    for (const n of news) {
      const m = matchOne(f, `${n.title} ${n.summary} ${n.relevanceNote ?? ""}`, confirmedIds.has(f.id));
      if (m) { best = { news: n, kind: m.kind, on: m.on }; break; } // news is newest-first, so the first hit is the most recent
    }
    if (!best) continue;
    const { target } = await resolveTarget(orgId, f);
    const host = target || "";
    matches.push({
      id: `bridge:${f.id}:${best.news.id}`,
      findingId: f.id,
      findingTitle: f.title,
      severity: f.severity,
      host,
      matchKind: best.kind,
      matchedOn: best.on,
      news: { id: best.news.id, title: best.news.title, sourceName: best.news.sourceName, sourceUrl: best.news.sourceUrl, publishedAt: best.news.publishedAt, category: best.news.category },
      explanation: explain(best.kind, best.on, f, host, best.news.title, register),
      derivedFrom: [f.id, `news:${best.news.id}`],
    });
  }
  // Highest severity first (an externally active exploit on a high-severity item leads).
  const order: Severity[] = ["critical", "high", "medium", "low", "info"];
  matches.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity) || a.findingId.localeCompare(b.findingId));
  return matches;
}
