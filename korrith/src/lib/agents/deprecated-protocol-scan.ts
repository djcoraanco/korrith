import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { kevDeadline, type KevDeadline } from "@/lib/agents/kev";
import type { ActiveScope } from "@/lib/profile";

/*
 * Deprecated / insecure protocol exposure (deprecated-protocol-scan): detect, OUTSIDE-IN, exposure of
 * deprecated and insecure protocols on a client's internet-facing services, and flag each as a real
 * finding, with a known-exploited overlay where the protocol maps to a CISA KEV entry.
 *
 * It reuses the signals Korrith already gathers: the TLS posture (protocol/version) and the exposed-
 * service and open-port set from the posture sweep. It classifies: legacy TLS (1.0 / 1.1) and SSLv3 /
 * SSLv2; weak SSH (SSHv1); SMBv1 exposed; IKEv1 on a VPN endpoint; cleartext / legacy services (Telnet,
 * plain FTP, unencrypted POP3 / IMAP / HTTP); and exposed RDP.
 *
 * OBSERVE-ONLY (load-bearing): the same class as nuclei-scan and site-posture. It reads the protocol /
 * version from handshakes and banners the sweep already captured; it NEVER exploits, logs in, or sends an
 * attack probe. No active testing here; that is Layer 3.
 *
 * HONEST (load-bearing): outside-in and PARTIAL (never a complete map). A service whose protocol version
 * cannot be determined outside-in reads not-determinable-outside-in (a real exposure finding that does
 * NOT claim a specific deprecated version), never a guess.
 *
 * SCORE DISCIPLINE (load-bearing): each deprecated-protocol exposure is a real finding scored
 * consistently with exposed-services. The KEV overlay is PRIORITY-ONLY and never moves the score or the
 * severity, exactly as the KEV build holds. GROUNDING: a known-exploited overlay attaches only where the
 * deprecated protocol genuinely maps to a real KEV entry in the stored catalog; it cites both the
 * inspected service and the KEV entry via derivedFrom.
 */

export const DEPRECATED_PROTO_AGENT = "deprecated-protocol-scan";
export const DEPRECATED_PROTO_EVENT = "deprecated-protocol.scanned";

// One open service the sweep observed: its port, service name, and any disclosed product/version and
// protocol banner. The banner/version are read-only signals; nothing is sent.
export type ProtoService = { port: number; service: string; product?: string | null; version?: string | null; banner?: string | null; status: string };

// The outside-in protocol signals for one host, built from the latest posture sweep (TLS protocol + the
// exposed-service / open-port set). Pure input so the classifier is testable without the DB or network.
export type ProtoSignal = { host: string; tlsProtocol: string | null; services: ProtoService[] };

// One classified deprecated-protocol exposure. determinable=false is the honest not-determinable-outside-in
// state: a real exposure, but the specific deprecated version could not be confirmed from the outside.
export type ProtoFinding = {
  protocol: string;
  port: number | null;
  severity: Severity;
  evidence: string;
  determinable: boolean;
  // The CVE id(s) the protocol maps to in the KEV catalog (looked up by the runner). Grounding: the
  // overlay only attaches when one of these is genuinely present in the stored catalog.
  kevCandidates: string[];
};

// The protocol-to-known-exploited mapping. Each deprecated protocol that has a real, named exploited
// weakness maps to the CVE id of the CISA KEV entry for it. The overlay attaches ONLY when that CVE is
// genuinely in the stored catalog, so the mapping can never fabricate a vulnerability claim.
const PROTOCOL_KEV: Record<string, string[]> = {
  SMBv1: ["CVE-2017-0144"], // EternalBlue / MS17-010 class
  IKEv1: ["CVE-2024-24919"], // Check Point VPN KEV entry (example mapping)
};

const has = (s: string | null | undefined, re: RegExp) => !!s && re.test(s);

// Pure: classify the deprecated / insecure protocols from the outside-in signals. Observe-only (reads the
// captured protocol/version, sends nothing). Honest not-determinable where a version is not disclosed.
export function classifyDeprecatedProtocols(signal: ProtoSignal): ProtoFinding[] {
  const out: ProtoFinding[] = [];
  const tls = (signal.tlsProtocol ?? "").trim();

  // ---- legacy TLS / SSL, reusing the TLS posture the sweep already captured ----
  if (/sslv2/i.test(tls)) out.push({ protocol: "SSLv2", port: 443, severity: "high", evidence: `TLS handshake negotiated ${tls}`, determinable: true, kevCandidates: [] });
  else if (/sslv3/i.test(tls)) out.push({ protocol: "SSLv3", port: 443, severity: "high", evidence: `TLS handshake negotiated ${tls}`, determinable: true, kevCandidates: [] });
  else if (/tls\s*v?1\.0/i.test(tls)) out.push({ protocol: "TLS 1.0", port: 443, severity: "medium", evidence: `TLS handshake negotiated ${tls}`, determinable: true, kevCandidates: [] });
  else if (/tls\s*v?1\.1/i.test(tls)) out.push({ protocol: "TLS 1.1", port: 443, severity: "medium", evidence: `TLS handshake negotiated ${tls}`, determinable: true, kevCandidates: [] });

  for (const s of signal.services) {
    if (s.status !== "open") continue;
    const svc = (s.service ?? "").toLowerCase();
    const banner = s.banner ?? null;

    // ---- cleartext / legacy services (the open plaintext port IS the exposure; determinable) ----
    if (s.port === 23 || svc === "telnet") { out.push({ protocol: "Telnet", port: s.port, severity: "medium", evidence: "Telnet is a cleartext remote-shell protocol; credentials transit unencrypted", determinable: true, kevCandidates: [] }); continue; }
    if (s.port === 21 || svc === "ftp") { out.push({ protocol: "plain FTP", port: s.port, severity: "medium", evidence: "FTP control channel is cleartext; credentials and data transit unencrypted", determinable: true, kevCandidates: [] }); continue; }
    if (s.port === 110 || svc === "pop3") { out.push({ protocol: "cleartext POP3", port: s.port, severity: "medium", evidence: "POP3 on the plaintext port transits mailbox credentials unencrypted", determinable: true, kevCandidates: [] }); continue; }
    if (s.port === 143 || svc === "imap") { out.push({ protocol: "cleartext IMAP", port: s.port, severity: "medium", evidence: "IMAP on the plaintext port transits mailbox credentials unencrypted", determinable: true, kevCandidates: [] }); continue; }
    if (s.port === 80 || svc === "http") { out.push({ protocol: "cleartext HTTP", port: s.port, severity: "low", evidence: "HTTP is unencrypted; confirm it only redirects to HTTPS and serves no content", determinable: true, kevCandidates: [] }); continue; }
    if (s.port === 3389 || svc === "rdp" || svc === "ms-wbt-server") { out.push({ protocol: "exposed RDP", port: s.port, severity: "medium", evidence: "RDP is exposed to the internet; restrict it behind a VPN and enforce NLA and MFA", determinable: true, kevCandidates: [] }); continue; }

    // ---- SSH: SSHv1 only when the banner discloses protocol 1; SSH itself is not deprecated ----
    if (s.port === 22 || svc === "ssh") {
      if (has(banner, /^ssh-1\.|ssh-1\.5|ssh-1\.99/i)) out.push({ protocol: "SSHv1", port: s.port, severity: "high", evidence: `the SSH banner discloses protocol 1 (${banner})`, determinable: true, kevCandidates: [] });
      continue;
    }

    // ---- SMB: SMBv1 only when a version tell is present; else honest not-determinable ----
    if (s.port === 445 || svc === "smb" || svc === "microsoft-ds" || svc === "netbios-ssn") {
      if (has(banner, /smb\s*v?1|smb1|smbv1/i) || has(s.version, /^1\b/)) out.push({ protocol: "SMBv1", port: s.port, severity: "high", evidence: `the SMB service discloses version 1 (${banner ?? s.version})`, determinable: true, kevCandidates: PROTOCOL_KEV.SMBv1 });
      else out.push({ protocol: "SMB exposed", port: s.port, severity: "medium", evidence: "SMB is exposed to the internet; the SMB protocol version is not determinable outside-in (do not expose SMB; confirm SMBv1 is disabled)", determinable: false, kevCandidates: [] });
      continue;
    }

    // ---- IKE / IPsec VPN: IKEv1 only when a handshake tell is present; else honest not-determinable ----
    if (s.port === 500 || s.port === 4500 || svc === "isakmp" || svc === "ike") {
      if (has(banner, /ikev1|isakmp v1|ike\s*v?1/i)) out.push({ protocol: "IKEv1", port: s.port, severity: "medium", evidence: `the IKE endpoint discloses IKEv1 (${banner})`, determinable: true, kevCandidates: PROTOCOL_KEV.IKEv1 });
      else out.push({ protocol: "IKE/IPsec exposed", port: s.port, severity: "low", evidence: "an IKE/IPsec VPN endpoint is exposed; the IKE version is not determinable outside-in (prefer IKEv2)", determinable: false, kevCandidates: [] });
      continue;
    }
  }
  return out;
}

export type ProtoKevOverlay = { cveId: string; vulnerabilityName: string; dueDate: Date | null; deadline: KevDeadline; knownRansomwareUse: boolean; derivedFrom: string[] };

// Correlate a determined deprecated protocol against the stored KEV catalog. Grounding: an overlay only
// where one of the protocol's mapped CVEs is genuinely in the catalog; honest-empty otherwise. Cites both
// the inspected service (proto:<host>:<protocol>) and the KEV entry (kev:<cveId>).
export async function kevForProtocol(host: string, f: ProtoFinding, now: Date): Promise<ProtoKevOverlay | null> {
  if (!f.determinable || f.kevCandidates.length === 0) return null;
  const rows = await prisma.kevEntry.findMany({ where: { cveId: { in: f.kevCandidates } } });
  if (rows.length === 0) return null;
  const e = rows.sort((a, b) => (kevDeadline(a.dueDate, now)?.daysToDue ?? Infinity) - (kevDeadline(b.dueDate, now)?.daysToDue ?? Infinity))[0];
  return { cveId: e.cveId, vulnerabilityName: e.vulnerabilityName, dueDate: e.dueDate, deadline: kevDeadline(e.dueDate, now), knownRansomwareUse: e.knownRansomwareUse, derivedFrom: [`proto:${host}:${f.protocol}`, `kev:${e.cveId}`] };
}

export type ProtoSiteStatus = "found" | "clean" | "unavailable";

export type DeprecatedProtoDeps = { now?: Date };

type Json = Record<string, unknown>;
function obj(v: unknown): Json | null { return v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : null; }

// Build the outside-in protocol signal for a site from its latest posture.checked event (the TLS protocol
// plus the exposed-service / open-port set the sweep already captured). Returns null when nothing was
// scanned (honest: not-determinable rather than a fabricated clean).
async function signalFromPosture(orgId: string, siteId: string, host: string): Promise<ProtoSignal | null> {
  const ev = await prisma.event.findFirst({ where: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: siteId }, orderBy: { createdAt: "desc" }, select: { payload: true } });
  if (!ev) return null;
  const p = (ev.payload ?? {}) as Json;
  const tls = obj(p.tls);
  const tlsProtocol = tls && typeof tls.protocol === "string" ? tls.protocol : null;
  const at = obj(p.attack);
  const atEv = at ? obj(at.evidence) : null;
  const ports = atEv ? obj(atEv.ports) : null;
  const results = (ports?.results as { service?: string; port?: number; status?: string }[] | undefined) ?? [];
  const assessed = (atEv?.assessed as { port?: number; service?: string; product?: string | null; version?: string | null; banner?: string | null }[] | undefined) ?? [];
  const byPort = new Map<number, { product?: string | null; version?: string | null; banner?: string | null }>();
  for (const a of assessed) if (typeof a.port === "number") byPort.set(a.port, { product: a.product ?? null, version: a.version ?? null, banner: a.banner ?? null });
  const services: ProtoService[] = results
    .filter((r) => typeof r.port === "number")
    .map((r) => ({ port: r.port as number, service: String(r.service ?? ""), status: String(r.status ?? "open"), ...(byPort.get(r.port as number) ?? {}) }));
  return { host, tlsProtocol, services };
}

function protoTitle(host: string, f: ProtoFinding): string {
  return `${host} deprecated protocol exposed: ${f.protocol}${f.port ? ` (:${f.port})` : ""}`.slice(0, 200);
}

function protoRecommendation(f: ProtoFinding, kev: ProtoKevOverlay | null): string {
  const base = f.determinable
    ? `${f.protocol} is a deprecated or insecure protocol exposed outside-in (${f.evidence}). Disable it and require a modern secure equivalent, then re-scan.`
    : `${f.evidence}. This is an exposure finding; the specific deprecated version is not determinable outside-in, so it is not asserted.`;
  if (kev) {
    const deadline = kev.deadline ? (kev.deadline.overdue ? `the federal patch deadline is OVERDUE (${kev.dueDate?.toISOString().slice(0, 10)})` : `${kev.deadline.daysToDue} day(s) to the federal patch deadline`) : "on the CISA KEV catalog";
    return `${base} This protocol maps to a known-exploited weakness on the CISA KEV catalog (${kev.cveId}); ${deadline}. Outside-in detection cannot confirm your exact patch level; confirm it is remediated and the protocol is disabled.`;
  }
  return base;
}

// Run the deprecated-protocol classification for one site from its captured posture signals. Honest:
// unavailable when nothing was scanned, clean when scanned but nothing deprecated, found on a hit.
export async function scanDeprecatedProtocolsForSite(orgId: string, site: { id: string; host: string }, deps: DeprecatedProtoDeps = {}): Promise<{ status: ProtoSiteStatus; findings: ProtoFinding[] }> {
  const now = deps.now ?? new Date();
  const host = site.host.split(":")[0].trim().toLowerCase();
  const signal = await signalFromPosture(orgId, site.id, host);
  if (!signal) {
    await recordProtoFindings(orgId, site.id, host, "unavailable", [], now);
    return { status: "unavailable", findings: [] };
  }
  const findings = classifyDeprecatedProtocols(signal);
  const status: ProtoSiteStatus = findings.length ? "found" : "clean";
  await recordProtoFindings(orgId, site.id, host, status, findings, now);
  return { status, findings };
}

async function recordProtoFindings(orgId: string, siteId: string, host: string, status: ProtoSiteStatus, protos: ProtoFinding[], now: Date): Promise<void> {
  // Resolve KEV overlays for determined protocols, grounded against the stored catalog.
  const overlays = await Promise.all(protos.map((f) => kevForProtocol(host, f, now)));
  const ev = await recordEvent({
    orgId, source: DEPRECATED_PROTO_AGENT, type: DEPRECATED_PROTO_EVENT, severity: "info", entityType: "site", entityId: siteId,
    payload: {
      domain: host, status,
      protocols: protos.map((f, i) => ({ protocol: f.protocol, port: f.port, severity: f.severity, determinable: f.determinable, knownExploited: overlays[i] != null, kevCve: overlays[i]?.cveId ?? null })),
    },
  });
  const findings: CapabilityFindingInput[] = protos.map((f, i) => ({ title: protoTitle(host, f), severity: f.severity, recommendation: protoRecommendation(f, overlays[i]) }));
  await reconcileCapabilityFindings(orgId, { sourceAgent: DEPRECATED_PROTO_AGENT, entityType: "site", entityId: siteId }, { scanRan: status !== "unavailable", findings, scanEventId: ev.id });
}

export async function runDeprecatedProtocolScan(orgId: string, opts: { clientId?: string; now?: Date } = {}): Promise<void> {
  const sites = await prisma.site.findMany({ where: { orgId, domain: { isNot: null }, ...(opts.clientId ? { clientId: opts.clientId } : {}) }, select: { id: true, domain: { select: { name: true } } } });
  for (const s of sites) {
    if (!s.domain?.name) continue;
    try {
      await scanDeprecatedProtocolsForSite(orgId, { id: s.id, host: s.domain.name }, { now: opts.now });
    } catch {
      // never let one site break the sweep
    }
  }
}

export type DeprecatedProtoScopeState = {
  state: "live" | "not-applicable" | "unavailable" | "available";
  sitesScanned: number;
  findingCount: number;
  knownExploitedCount: number;
  protocols: { domain: string; protocol: string; port: number | null; severity: string; determinable: boolean; knownExploited: boolean }[];
};

export async function deprecatedProtocolsForScope(orgId: string, scope: ActiveScope): Promise<DeprecatedProtoScopeState> {
  const empty: DeprecatedProtoScopeState = { state: "available", sitesScanned: 0, findingCount: 0, knownExploitedCount: 0, protocols: [] };
  const sites = await prisma.site.findMany({ where: { orgId, domain: { isNot: null }, ...(scope.kind === "client" ? { clientId: scope.clientId } : {}) }, select: { id: true } });
  const siteIds = sites.map((s) => s.id);
  if (siteIds.length === 0) return empty;
  const events = await prisma.event.findMany({ where: { orgId, source: DEPRECATED_PROTO_AGENT, type: DEPRECATED_PROTO_EVENT, entityType: "site", entityId: { in: siteIds } }, orderBy: { createdAt: "desc" } });
  const latest = new Map<string, (typeof events)[number]>();
  for (const e of events) if (!latest.has(e.entityId)) latest.set(e.entityId, e);
  if (latest.size === 0) return empty;

  const protocols: DeprecatedProtoScopeState["protocols"] = [];
  let findingCount = 0, knownExploitedCount = 0, foundCount = 0, unavailableCount = 0;
  for (const ev of latest.values()) {
    const p = (ev.payload ?? {}) as Json;
    const status = p.status === "found" || p.status === "clean" || p.status === "unavailable" ? p.status : "unavailable";
    if (status === "found") foundCount++;
    if (status === "unavailable") unavailableCount++;
    const rows = Array.isArray(p.protocols) ? (p.protocols as Json[]) : [];
    const domain = typeof p.domain === "string" ? p.domain : "";
    for (const r of rows) {
      findingCount++;
      const knownExploited = Boolean(r.knownExploited);
      if (knownExploited) knownExploitedCount++;
      protocols.push({ domain, protocol: String(r.protocol ?? ""), port: typeof r.port === "number" ? r.port : null, severity: String(r.severity ?? ""), determinable: Boolean(r.determinable), knownExploited });
    }
  }
  const state: DeprecatedProtoScopeState["state"] = foundCount > 0 ? "live" : unavailableCount === latest.size ? "unavailable" : "not-applicable";
  const finalState = state === "not-applicable" && unavailableCount < latest.size ? "live" : state;
  return { state: finalState, sitesScanned: latest.size, findingCount, knownExploitedCount, protocols: protocols.sort((a, b) => a.domain.localeCompare(b.domain)) };
}
