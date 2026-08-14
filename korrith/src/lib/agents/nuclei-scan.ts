import type { Prisma, Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import type { NucleiEvidence } from "@/lib/finding-evidence-schema";
import { enrichCveFindings, isCveId, kevEpssBadge } from "@/lib/agents/kev-epss";
import type { ActiveScope } from "@/lib/profile";

/*
 * Passive Nuclei web scanning (nuclei-scan): an OUTSIDE-IN capability that runs a curated
 * set of PASSIVE templates against each in-scope domain. Passive only: every template here
 * OBSERVES (a GET and a match on the response status/headers/body), never sends an exploit
 * payload and never mutates state. Active or intrusive templates are a Layer 3 boundary and
 * are excluded by construction. Self-contained: the template set is vendored, so the gate
 * needs no live template pull.
 *
 * Findings carry the template id and severity, attribute to the owning client (entityType
 * "site"), and any version-CVE finding is fed through the same vuln-scan/KEV/EPSS pipeline.
 */

export const NUCLEI_AGENT = "nuclei-scan";
export const NUCLEI_EVENT = "nuclei.scanned";

type Json = Record<string, unknown>;

export type PassiveTemplate = {
  id: string;
  name: string;
  severity: Severity;
  path: string;
  // The passive matcher: observes the response only. Returns true on a confident match.
  match: (resp: { status: number; headers: Record<string, string>; body: string }) => boolean;
  // A known CVE this fingerprint maps to (fed through KEV/EPSS), when applicable.
  cve?: string;
  remediation: string;
};

const has = (body: string, re: RegExp) => re.test(body);

// The vendored PASSIVE template set. Each observes a response; none sends a payload or
// mutates state. Exported so the passivity discipline is testable.
export const PASSIVE_TEMPLATES: PassiveTemplate[] = [
  { id: "exposed-wp-admin", name: "exposed WordPress admin panel", severity: "medium", path: "/wp-admin/", match: (r) => r.status < 400 && has(r.body, /<form[^>]+name=["']loginform["']|user_login|wp-submit/i), remediation: "Restrict /wp-admin to known IPs or behind a VPN, and enforce MFA on admin accounts." },
  { id: "exposed-phpmyadmin", name: "exposed phpMyAdmin", severity: "high", path: "/phpmyadmin/", match: (r) => r.status < 400 && has(r.body, /phpMyAdmin|pma_username/i), remediation: "Remove public access to phpMyAdmin or place it behind a VPN; never expose database tooling to the internet." },
  { id: "exposed-admin-login", name: "exposed admin/login panel", severity: "low", path: "/admin/", match: (r) => r.status < 400 && has(r.body, /<input[^>]+type=["']password["']/i) && has(r.body, /admin|login|sign in/i), remediation: "Restrict the admin panel to a private network or VPN and enforce MFA." },
  { id: "default-install-page", name: "default install/welcome page", severity: "low", path: "/", match: (r) => has(r.body, /Welcome to nginx!|Apache2 (Ubuntu |Debian )?Default Page|It works!|Test Page for the (Apache|Nginx)/i), remediation: "Replace the default web-server install page with the real application; a default page signals an unconfigured host." },
  { id: "exposed-env-file", name: "exposed .env config file", severity: "high", path: "/.env", match: (r) => r.status === 200 && has(r.body, /^[A-Z0-9_]+=.*$/m) && has(r.body, /APP_KEY|DB_PASSWORD|SECRET|API_KEY/i), remediation: "Remove the .env file from the web root immediately and rotate any exposed credentials; serve config from outside the document root." },
  { id: "exposed-git-config", name: "exposed .git/config", severity: "high", path: "/.git/config", match: (r) => r.status === 200 && has(r.body, /\[core\]|\[remote |repositoryformatversion/i), remediation: "Block access to the .git directory at the web server; an exposed repository leaks source and history." },
  { id: "exposed-backup-file", name: "exposed backup/archive file", severity: "medium", path: "/backup.sql", match: (r) => r.status === 200 && has(r.body, /INSERT INTO|CREATE TABLE|-- MySQL dump/i), remediation: "Remove the publicly served backup or archive file and store backups off the web root." },
  { id: "missing-security-txt", name: "missing security.txt", severity: "info", path: "/.well-known/security.txt", match: (r) => r.status === 404, remediation: "Publish a /.well-known/security.txt with a security contact so researchers can report issues." },
];

// A version-fingerprint template family (header/body version tells mapped to a known CVE).
// Kept passive: it reads the disclosed version only, never probes the vulnerability.
export const VERSION_CVE_TEMPLATES: { id: string; product: string; re: RegExp; cve: string; severity: Severity }[] = [
  { id: "jquery-xss-version", product: "jQuery", re: /jquery[/-]([12]\.[0-9.]+)\.min\.js/i, cve: "CVE-2020-11022", severity: "medium" },
];

export type NucleiSiteStatus = "found" | "clean" | "unavailable" | "not-applicable";

export type NucleiScanDeps = {
  // Injectable fetcher: returns the response for a path, or null when unreachable.
  fetchUrl?: (url: string) => Promise<{ status: number; headers: Record<string, string>; body: string } | null>;
  fetchKev?: () => Promise<{ raw: string | null; reason: string | null }>;
  fetchEpss?: (cveIds: string[]) => Promise<{ raw: string | null; reason: string | null }>;
};

async function fetchUrlDefault(url: string) {
  try {
    const res = await fetch(url, { headers: { accept: "*/*", "user-agent": "korrith-nuclei/1.0" }, signal: AbortSignal.timeout(8000), redirect: "follow" });
    const headers: Record<string, string> = {};
    res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
    return { status: res.status, headers, body: (await res.text()).slice(0, 200_000) };
  } catch {
    return null;
  }
}

export type NucleiHit = { id: string; name: string; severity: Severity; cve?: string };

// Run the passive template set against one site. Honest: unavailable when nothing could
// be fetched, not-applicable when reachable but no template matched, found on a match.
export async function runNucleiForSite(orgId: string, site: { id: string; host: string }, deps: NucleiScanDeps = {}): Promise<{ status: NucleiSiteStatus; hits: NucleiHit[] }> {
  const fetchUrl = deps.fetchUrl ?? fetchUrlDefault;
  const host = site.host.split(":")[0].trim().toLowerCase();
  const hits: NucleiHit[] = [];
  let anyReachable = false;

  for (const t of PASSIVE_TEMPLATES) {
    const resp = await fetchUrl(`https://${host}${t.path}`);
    if (resp == null) continue;
    anyReachable = true;
    if (t.match(resp)) hits.push({ id: t.id, name: t.name, severity: t.severity, cve: t.cve });
    // Version-CVE fingerprints on the homepage body.
    if (t.path === "/") {
      for (const v of VERSION_CVE_TEMPLATES) {
        if (v.re.test(resp.body)) hits.push({ id: v.id, name: `${v.product} ${v.cve}`, severity: v.severity, cve: v.cve });
      }
    }
  }

  if (!anyReachable) {
    await recordNucleiFindings(orgId, site.id, host, { status: "unavailable", hits: [], cveBadges: {} });
    return { status: "unavailable", hits: [] };
  }

  // Feed any version-CVE hits through the same KEV/EPSS prioritization as any CVE.
  const cveIds = [...new Set(hits.map((h) => h.cve).filter((c): c is string => Boolean(c) && isCveId(c!)))];
  const enr = cveIds.length ? await enrichCveFindings(cveIds, { fetchKev: deps.fetchKev, fetchEpss: deps.fetchEpss }) : null;
  const cveBadges: Record<string, string> = {};
  for (const id of cveIds) cveBadges[id] = kevEpssBadge(enr?.byId[id], enr?.epssAvailable ?? false);

  const status: NucleiSiteStatus = hits.length ? "found" : "not-applicable";
  await recordNucleiFindings(orgId, site.id, host, { status, hits, cveBadges });
  return { status, hits };
}

async function recordNucleiFindings(orgId: string, siteId: string, host: string, payload: { status: NucleiSiteStatus; hits: NucleiHit[]; cveBadges: Record<string, string> }): Promise<void> {
  const ev = await recordEvent({
    orgId, source: NUCLEI_AGENT, type: NUCLEI_EVENT, severity: "info", entityType: "site", entityId: siteId,
    payload: { domain: host, status: payload.status, hits: payload.hits.map((h) => ({ id: h.id, name: h.name, severity: h.severity, cve: h.cve ?? null })), cveBadges: payload.cveBadges },
  });

  const findings = buildNucleiFindingInputs(host, payload.hits, payload.cveBadges);

  await reconcileCapabilityFindings(orgId, { sourceAgent: NUCLEI_AGENT, entityType: "site", entityId: siteId }, { scanRan: payload.status !== "unavailable", findings, scanEventId: ev.id });
}

// Build the capability findings from the passive-template hits. Pure and exported so the exact
// text AND the structured evidence are unit-testable without a live scan (Stage 1/2/3 pattern).
// S4 Stage 4: each hit ALSO-writes its NucleiHit facts as NucleiEvidence (a superset of what the
// S2 nuclei extractor parses). The title/recommendation text is UNCHANGED (byte-for-byte). Every
// produced finding is a hit finding (empty hits -> no findings), so there is no coverage finding
// to exclude. A hit with no version-matched CVE carries cve: null (honest, never invented).
export function buildNucleiFindingInputs(host: string, hits: NucleiHit[], cveBadges: Record<string, string>): CapabilityFindingInput[] {
  return hits.map((h) => {
    const tpl = PASSIVE_TEMPLATES.find((t) => t.id === h.id);
    const badge = h.cve ? cveBadges[h.cve] : null;
    const evidence: NucleiEvidence = { type: "nuclei", templateId: h.id, name: h.name, cve: h.cve ?? null, severity: h.severity };
    return {
      title: `${host} passive scan: ${h.name} [${h.id}]`.slice(0, 200),
      severity: h.severity,
      // Remediation is the action only; the observed template id and CVE are the evidence.
      recommendation: `${tpl?.remediation ?? "Review the matched template and restrict or remove the exposed surface."}${h.cve ? ` Tracked CVE ${h.cve}${badge ? ` (${badge})` : ""}; prioritized through KEV + EPSS.` : ""} Then re-scan to confirm.`,
      evidence: evidence as unknown as Prisma.InputJsonValue,
    };
  });
}

export async function runNucleiScan(orgId: string, opts: { clientId?: string; fetchUrl?: NucleiScanDeps["fetchUrl"] } = {}): Promise<void> {
  const sites = await prisma.site.findMany({ where: { orgId, domain: { isNot: null }, ...(opts.clientId ? { clientId: opts.clientId } : {}) }, select: { id: true, domain: { select: { name: true } } } });
  for (const s of sites) {
    if (!s.domain?.name) continue;
    try {
      await runNucleiForSite(orgId, { id: s.id, host: s.domain.name }, { fetchUrl: opts.fetchUrl });
    } catch {
      // never let one site break the sweep
    }
  }
}

export type NucleiScopeState = {
  state: "live" | "not-applicable" | "unavailable" | "available";
  sitesScanned: number;
  findingCount: number;
  cveCount: number;
  sites: { domain: string; status: NucleiSiteStatus; findings: number }[];
};

export async function nucleiScanForScope(orgId: string, scope: ActiveScope): Promise<NucleiScopeState> {
  const empty: NucleiScopeState = { state: "available", sitesScanned: 0, findingCount: 0, cveCount: 0, sites: [] };
  const sites = await prisma.site.findMany({ where: { orgId, domain: { isNot: null }, ...(scope.kind === "client" ? { clientId: scope.clientId } : {}) }, select: { id: true } });
  const siteIds = sites.map((s) => s.id);
  if (siteIds.length === 0) return empty;
  const events = await prisma.event.findMany({ where: { orgId, source: NUCLEI_AGENT, type: NUCLEI_EVENT, entityType: "site", entityId: { in: siteIds } }, orderBy: { createdAt: "desc" } });
  const latest = new Map<string, (typeof events)[number]>();
  for (const e of events) if (!latest.has(e.entityId)) latest.set(e.entityId, e);
  if (latest.size === 0) return empty;

  const rows: NucleiScopeState["sites"] = [];
  let findingCount = 0, cveCount = 0, foundCount = 0, unavailableCount = 0;
  for (const ev of latest.values()) {
    const p = (ev.payload ?? {}) as Json;
    const status = (p.status === "found" || p.status === "clean" || p.status === "not-applicable" || p.status === "unavailable" ? p.status : "unavailable") as NucleiSiteStatus;
    const hits = Array.isArray(p.hits) ? (p.hits as NucleiHit[]) : [];
    if (status === "found") foundCount++;
    if (status === "unavailable") unavailableCount++;
    findingCount += hits.length;
    cveCount += hits.filter((h) => h.cve).length;
    rows.push({ domain: typeof p.domain === "string" ? p.domain : "", status, findings: hits.length });
  }
  const state: NucleiScopeState["state"] = foundCount > 0 ? "live" : unavailableCount === latest.size ? "unavailable" : "not-applicable";
  // A scope that ran and reached domains but matched nothing is still "live" coverage
  // (the scan ran); reserve not-applicable for nothing reachable.
  const finalState = state === "not-applicable" && unavailableCount < latest.size ? "live" : state;
  return { state: finalState, sitesScanned: latest.size, findingCount, cveCount, sites: rows.sort((a, b) => a.domain.localeCompare(b.domain)) };
}
