import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { isSecurityFinding } from "@/lib/cyber";
import type { ActiveScope } from "@/lib/profile";

/*
 * Outside-in API security assessment (api-security-scan): discover a client's internet-facing API surface
 * and flag exposure and misconfiguration, observe-only, and PROPOSE (never run) the active auth / BOLA
 * validations as gated Layer 3 items.
 *
 * OBSERVE-ONLY (load-bearing): this Layer 1 build is outside-in API DISCOVERY and UNAUTHENTICATED exposure
 * checks only (GET probes of common API bases and spec paths). It NEVER attempts authentication bypass,
 * BOLA / IDOR, injection, or any active exploit. The active auth and BOLA validation is a SEPARATE Layer 3
 * gated capability, proposed (propose-only) here and DENIED without an active authorization.
 *
 * HONEST (load-bearing): discovery is outside-in and PARTIAL (never a complete API inventory). An endpoint
 * it cannot characterize reads not-determinable, never a guess. GROUNDING: every finding traces to a real
 * discovered endpoint or spec; no fabricated API.
 *
 * SCORE DISCIPLINE: each finding is a real finding scored consistently with the other outside-in findings.
 */

export const API_AGENT = "api-security-scan";
export const API_EVENT = "api-security.scanned";

// The marker the propose-only Layer 3 handoff keys on: a discovered AUTHENTICATED endpoint (auth is
// enforced) is an anchor for a gated auth/BOLA validation, never a weakness on its own.
export const API_AUTH_MARKER = "[api-auth]";

// One passive GET probe response (observe-only; nothing is POSTed and no payload is sent).
export type ApiProbe = { path: string; status: number; headers: Record<string, string>; body: string };

export type ApiFinding = {
  kind: "spec-exposed" | "graphql-introspection" | "unauthenticated-endpoint" | "authenticated-endpoint" | "permissive-cors" | "missing-transport-security" | "exposed-api-key" | "not-determinable";
  path: string;
  severity: Severity;
  evidence: string;
  determinable: boolean;
  // True for a discovered authenticated endpoint: the propose-only Layer 3 auth/BOLA validation anchor.
  authValidationCandidate: boolean;
};

// The common API bases and spec/doc paths probed outside-in with a GET. Discovery is partial by nature.
export const API_BASE_PATHS = ["/api", "/api/v1", "/v1", "/v2", "/graphql"];
export const API_SPEC_PATHS = ["/swagger.json", "/openapi.json", "/v3/api-docs", "/api-docs", "/swagger-ui.html", "/.well-known/openapi-configuration"];

const isJson = (h: Record<string, string>) => /application\/(json|.*\+json)/i.test(h["content-type"] ?? "");
const KEY_RE = /AKIA[0-9A-Z]{16}|api[_-]?key["']?\s*[:=]\s*["'][A-Za-z0-9_\-]{16,}|bearer\s+[A-Za-z0-9._\-]{24,}/i;

// Pure: classify the API findings from the passive GET probe responses. Observe-only (reads responses,
// sends nothing). Honest not-determinable for a reachable API base it cannot characterize.
export function classifyApiResponses(host: string, probes: ApiProbe[]): ApiFinding[] {
  const out: ApiFinding[] = [];
  const seenKinds = new Set<string>();

  // Permissive CORS, observed on ANY probe response.
  for (const p of probes) {
    const acao = p.headers["access-control-allow-origin"];
    if (acao === "*") {
      const creds = /^true$/i.test(p.headers["access-control-allow-credentials"] ?? "");
      if (!seenKinds.has("permissive-cors")) {
        out.push({ kind: "permissive-cors", path: p.path, severity: creds ? "high" : "medium", evidence: `Access-Control-Allow-Origin: *${creds ? " with Access-Control-Allow-Credentials: true (any origin can read authenticated responses)" : ""}`, determinable: true, authValidationCandidate: false });
        seenKinds.add("permissive-cors");
      }
    }
  }

  for (const p of probes) {
    const body = p.body ?? "";

    // Exposed API key in a discovered spec/body (a distinct surface; secret-scan and supply-chain own the
    // source and third-party-script key detection, this only reads the exposed API doc, never duplicating).
    if (p.status < 400 && KEY_RE.test(body) && !seenKinds.has("exposed-api-key")) {
      out.push({ kind: "exposed-api-key", path: p.path, severity: "high", evidence: `an API key/token pattern is exposed in the response at ${p.path}`, determinable: true, authValidationCandidate: false });
      seenKinds.add("exposed-api-key");
    }

    // Exposed API documentation / schema (Swagger / OpenAPI).
    if (API_SPEC_PATHS.includes(p.path) && p.status < 400 && (/"(openapi|swagger)"\s*:/.test(body) || /\bpaths\b\s*:/.test(body) || /swagger-ui|redoc|openapi/i.test(body))) {
      out.push({ kind: "spec-exposed", path: p.path, severity: "medium", evidence: `a publicly reachable API specification/documentation is served at ${p.path}`, determinable: true, authValidationCandidate: false });
      continue;
    }

    if (p.path === "/graphql") {
      if (p.status < 500 && /graphiql|graphql playground|__schema|"data"|"errors"|must provide query/i.test(body)) {
        const introspection = /graphiql|playground|__schema|introspection/i.test(body);
        out.push({ kind: introspection ? "graphql-introspection" : "unauthenticated-endpoint", path: p.path, severity: "medium", evidence: introspection ? "a GraphQL endpoint exposes introspection or an interactive playground" : "a GraphQL endpoint is reachable", determinable: true, authValidationCandidate: false });
      }
      continue;
    }

    if (API_BASE_PATHS.includes(p.path)) {
      // Authenticated endpoint discovered (auth enforced): the propose-only Layer 3 anchor, never a weakness.
      if (p.status === 401 || p.status === 403) {
        out.push({ kind: "authenticated-endpoint", path: p.path, severity: "info", evidence: `the API base ${p.path} requires authentication (HTTP ${p.status})`, determinable: true, authValidationCandidate: true });
        continue;
      }
      // Unauthenticated endpoint exposed: returns data without auth.
      if (p.status === 200 && isJson(p.headers)) {
        const hstsMissing = !(p.headers["strict-transport-security"]);
        out.push({ kind: "unauthenticated-endpoint", path: p.path, severity: "high", evidence: `the API base ${p.path} returns JSON without authentication (HTTP 200)`, determinable: true, authValidationCandidate: false });
        if (hstsMissing) out.push({ kind: "missing-transport-security", path: p.path, severity: "medium", evidence: `the API response at ${p.path} is missing Strict-Transport-Security (HSTS)`, determinable: true, authValidationCandidate: false });
        continue;
      }
      // Reachable but uncharacterizable: honest not-determinable, never a guessed verdict.
      if (p.status === 200 && !isJson(p.headers)) {
        out.push({ kind: "not-determinable", path: p.path, severity: "info", evidence: `${p.path} is reachable but its API nature could not be characterized outside-in (not-determinable)`, determinable: false, authValidationCandidate: false });
      }
    }
  }
  return out;
}

export type ApiScanDeps = { fetchUrl?: (url: string) => Promise<{ status: number; headers: Record<string, string>; body: string } | null>; now?: Date };

async function fetchUrlDefault(url: string) {
  try {
    const res = await fetch(url, { headers: { accept: "application/json,*/*", "user-agent": "korrith-api/1.0" }, signal: AbortSignal.timeout(8000), redirect: "follow" });
    const headers: Record<string, string> = {};
    res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
    return { status: res.status, headers, body: (await res.text()).slice(0, 200_000) };
  } catch {
    return null;
  }
}

export type ApiSiteStatus = "found" | "clean" | "unavailable";

function apiTitle(host: string, f: ApiFinding): string {
  const label: Record<ApiFinding["kind"], string> = {
    "spec-exposed": "exposed API documentation/schema",
    "graphql-introspection": "GraphQL introspection/playground exposed",
    "unauthenticated-endpoint": "unauthenticated API endpoint exposed",
    "authenticated-endpoint": `API endpoint requires authentication ${API_AUTH_MARKER}`,
    "permissive-cors": "permissive CORS on API",
    "missing-transport-security": "API missing transport security (HSTS)",
    "exposed-api-key": "exposed API key in API response",
    "not-determinable": "API endpoint not characterizable outside-in",
  };
  return `${host} API: ${label[f.kind]} (${f.path})`.slice(0, 200);
}

function apiRecommendation(f: ApiFinding): string {
  if (f.kind === "authenticated-endpoint") {
    return `Authentication is enforced at ${f.path} (good). Argus proposes a gated Layer 3 auth / BOLA / IDOR validation to confirm authorization cannot be bypassed. It is propose-only: DENIED without an active authorization, and never run from a page.`;
  }
  if (!f.determinable) return `${f.evidence}. This is an exposure-discovery note; the API nature is not asserted (not-determinable outside-in).`;
  return `${f.evidence}. Restrict or authenticate this surface and remove the exposure, then re-scan. Observe-only discovery: confirm with a gated Layer 3 validation where active confirmation is needed.`;
}

export async function scanApiSurfaceForSite(orgId: string, site: { id: string; host: string }, deps: ApiScanDeps = {}): Promise<{ status: ApiSiteStatus; findings: ApiFinding[] }> {
  const fetchUrl = deps.fetchUrl ?? fetchUrlDefault;
  const host = site.host.split(":")[0].trim().toLowerCase();
  const paths = [...API_BASE_PATHS, ...API_SPEC_PATHS];
  const probes: ApiProbe[] = [];
  let anyReachable = false;
  for (const path of paths) {
    const resp = await fetchUrl(`https://${host}${path}`);
    if (resp == null) continue;
    anyReachable = true;
    probes.push({ path, status: resp.status, headers: resp.headers, body: resp.body });
  }
  if (!anyReachable) {
    await recordApiFindings(orgId, site.id, host, "unavailable", []);
    return { status: "unavailable", findings: [] };
  }
  const findings = classifyApiResponses(host, probes);
  const status: ApiSiteStatus = findings.length ? "found" : "clean";
  await recordApiFindings(orgId, site.id, host, status, findings);
  return { status, findings };
}

async function recordApiFindings(orgId: string, siteId: string, host: string, status: ApiSiteStatus, apis: ApiFinding[]): Promise<void> {
  const ev = await recordEvent({
    orgId, source: API_AGENT, type: API_EVENT, severity: "info", entityType: "site", entityId: siteId,
    payload: { domain: host, status, findings: apis.map((f) => ({ kind: f.kind, path: f.path, severity: f.severity, determinable: f.determinable, authValidationCandidate: f.authValidationCandidate })) },
  });
  const findings: CapabilityFindingInput[] = apis.map((f) => ({ title: apiTitle(host, f), severity: f.severity, recommendation: apiRecommendation(f) }));
  await reconcileCapabilityFindings(orgId, { sourceAgent: API_AGENT, entityType: "site", entityId: siteId }, { scanRan: status !== "unavailable", findings, scanEventId: ev.id });
}

export async function runApiSecurityScan(orgId: string, opts: { clientId?: string; fetchUrl?: ApiScanDeps["fetchUrl"]; now?: Date } = {}): Promise<void> {
  const sites = await prisma.site.findMany({ where: { orgId, domain: { isNot: null }, ...(opts.clientId ? { clientId: opts.clientId } : {}) }, select: { id: true, domain: { select: { name: true } } } });
  for (const s of sites) {
    if (!s.domain?.name) continue;
    try {
      await scanApiSurfaceForSite(orgId, { id: s.id, host: s.domain.name }, { fetchUrl: opts.fetchUrl, now: opts.now });
    } catch {
      // never let one site break the sweep
    }
  }
}

export type ApiAuthCandidate = { id: string; title: string; reason: string };

// The discovered AUTHENTICATED API endpoints worth a gated Layer 3 auth / BOLA validation. PROPOSE-ONLY:
// this returns candidates for the gated engine to preview; it probes nothing and runs nothing. Scope-bound.
export async function apiAuthEndpointsWorthValidating(orgId: string, scope: ActiveScope, limit = 10): Promise<ApiAuthCandidate[]> {
  const open: ("open" | "acknowledged")[] = ["open", "acknowledged"];
  const where = scope.kind === "client"
    ? { orgId, status: { in: open }, sourceAgent: API_AGENT, OR: [{ entityType: "client", entityId: scope.clientId }, { entityType: "site", entityId: { in: (await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } })).map((s) => s.id) } }] }
    : { orgId, status: { in: open }, sourceAgent: API_AGENT };
  const rows = await prisma.insight.findMany({ where, select: { id: true, title: true, sourceAgent: true, entityType: true, recommendation: true } });
  return rows
    .filter((r) => isSecurityFinding(r) && r.title.includes(API_AUTH_MARKER))
    .slice(0, limit)
    .map((r) => ({ id: r.id, title: r.title, reason: "a discovered authenticated API endpoint; propose a gated, propose-only Layer 3 auth/BOLA/IDOR validation (never run from a page)" }));
}

export type ApiScopeState = {
  state: "live" | "not-applicable" | "unavailable" | "available";
  sitesScanned: number;
  findingCount: number;
  authCandidateCount: number;
  findings: { domain: string; kind: string; path: string; severity: string; determinable: boolean }[];
};

export async function apiSecurityForScope(orgId: string, scope: ActiveScope): Promise<ApiScopeState> {
  const empty: ApiScopeState = { state: "available", sitesScanned: 0, findingCount: 0, authCandidateCount: 0, findings: [] };
  const sites = await prisma.site.findMany({ where: { orgId, domain: { isNot: null }, ...(scope.kind === "client" ? { clientId: scope.clientId } : {}) }, select: { id: true } });
  const siteIds = sites.map((s) => s.id);
  if (siteIds.length === 0) return empty;
  const events = await prisma.event.findMany({ where: { orgId, source: API_AGENT, type: API_EVENT, entityType: "site", entityId: { in: siteIds } }, orderBy: { createdAt: "desc" } });
  const latest = new Map<string, (typeof events)[number]>();
  for (const e of events) if (!latest.has(e.entityId)) latest.set(e.entityId, e);
  if (latest.size === 0) return empty;

  type Json = Record<string, unknown>;
  const findings: ApiScopeState["findings"] = [];
  let findingCount = 0, authCandidateCount = 0, foundCount = 0, unavailableCount = 0;
  for (const ev of latest.values()) {
    const p = (ev.payload ?? {}) as Json;
    const status = p.status === "found" || p.status === "clean" || p.status === "unavailable" ? p.status : "unavailable";
    if (status === "found") foundCount++;
    if (status === "unavailable") unavailableCount++;
    const rows = Array.isArray(p.findings) ? (p.findings as Json[]) : [];
    const domain = typeof p.domain === "string" ? p.domain : "";
    for (const r of rows) {
      findingCount++;
      if (r.authValidationCandidate) authCandidateCount++;
      findings.push({ domain, kind: String(r.kind ?? ""), path: String(r.path ?? ""), severity: String(r.severity ?? ""), determinable: Boolean(r.determinable) });
    }
  }
  const state: ApiScopeState["state"] = foundCount > 0 ? "live" : unavailableCount === latest.size ? "unavailable" : "not-applicable";
  const finalState = state === "not-applicable" && unavailableCount < latest.size ? "live" : state;
  return { state: finalState, sitesScanned: latest.size, findingCount, authCandidateCount, findings: findings.sort((a, b) => a.domain.localeCompare(b.domain)) };
}
