import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { kevDeadline, type KevDeadline } from "@/lib/agents/kev";
import type { ActiveScope } from "@/lib/profile";

/*
 * Edge-device fingerprinting (edge-device-scan): an OUTSIDE-IN capability that identifies
 * internet-facing edge appliances, VPN gateways and firewalls from the public-facing signals
 * Korrith already gathers (the login-portal path and body, response headers, the TLS certificate
 * subject and issuer). This is the FortiBleed / Check Point VPN / Ivanti class, where real breaches
 * start. It then correlates each fingerprinted product against the stored CISA KEV catalog and, on a
 * vendor/product match, attaches a known-exploited-firmware OVERLAY.
 *
 * OBSERVE-ONLY (load-bearing): the same class as nuclei-scan and site-posture. It reads public-facing
 * signals with a passive GET and NEVER logs in, exploits, or sends an attack probe. No active testing
 * here; that is Layer 3.
 *
 * HONEST (load-bearing): a fingerprint is PARTIAL by nature, never a complete or certain inventory. An
 * unidentifiable target reads honest-unknown (no fingerprint, never a fabricated device). A version not
 * exposed reads not-determinable-outside-in, never a guess.
 *
 * GROUNDING (load-bearing): a known-exploited-firmware flag appears ONLY on a real fingerprinted product
 * that genuinely matches a KEV entry for that vendor/product. The overlay is HONEST framing ("this
 * product has known-exploited CVEs; confirm your firmware is patched past them"), NOT a confirmed-
 * vulnerable claim: outside-in cannot confirm the exact patch level. It cites BOTH the fingerprint AND
 * the KEV entry via derivedFrom; honest-empty when there is no match.
 *
 * SCORE DISCIPLINE (load-bearing): an identified internet-facing appliance is a real posture finding,
 * scored consistently with exposed-services (a severity word). The KEV known-exploited overlay is
 * PRIORITY-ONLY and never moves the posture score or the severity, exactly as the KEV build holds.
 */

export const EDGE_AGENT = "edge-device-scan";
export const EDGE_EVENT = "edge-device.scanned";

type Json = Record<string, unknown>;

// One appliance-family signature. Every matcher OBSERVES a public-facing signal (a login-portal path
// and body, a response header, the TLS cert subject/issuer); none sends a payload or attempts a login.
// kevVendor/kevProducts are matched against the stored CISA KEV catalog (vendorProject/product), so the
// known-exploited-firmware overlay is grounded in a real catalog entry for that vendor/product.
export type EdgeSignature = {
  id: string;
  vendor: string;
  product: string;
  category: "vpn" | "firewall" | "edge";
  // Login-portal paths to probe with a passive GET. The path itself is a strong fingerprint here.
  paths: string[];
  body: RegExp[];
  headers: { name: string; re: RegExp }[];
  cert: RegExp[]; // matched against the TLS certificate subject/issuer
  // Optional version tell. Most of these appliances do NOT disclose a version outside-in; default is
  // not-determinable-outside-in, never a guess.
  version: RegExp[];
  // CISA KEV correlation keys (the catalog vendorProject + product keywords for this family).
  kevVendor: RegExp;
  kevProducts: RegExp;
};

// The common internet-facing appliance families. Passive fingerprints only.
export const EDGE_SIGNATURES: EdgeSignature[] = [
  {
    id: "fortinet-fortigate",
    vendor: "Fortinet",
    product: "FortiGate / FortiOS",
    category: "vpn",
    paths: ["/remote/login", "/remote/login?lang=en"],
    body: [/\/remote\/login/i, /fgt_lang/i, /forticlient/i, /sslvpn/i, /fortigate/i],
    headers: [{ name: "set-cookie", re: /SVPNCOOKIE|SVPNNETWORKCOOKIE/i }],
    cert: [/fortinet|fortigate|FGT[0-9A-Z]+/i],
    version: [/FortiOS[ -]v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i],
    kevVendor: /fortinet/i,
    kevProducts: /forti(os|gate|proxy)/i,
  },
  {
    id: "paloalto-globalprotect",
    vendor: "Palo Alto Networks",
    product: "GlobalProtect (PAN-OS)",
    category: "vpn",
    paths: ["/global-protect/login.esp", "/global-protect/portal/css/login.css"],
    body: [/global-?protect/i, /PanGlobalProtect/i, /gp-portal/i],
    headers: [],
    cert: [/palo alto|globalprotect|pan-os/i],
    version: [],
    kevVendor: /palo alto/i,
    kevProducts: /pan-os|globalprotect/i,
  },
  {
    id: "citrix-netscaler",
    vendor: "Citrix",
    product: "NetScaler ADC / Gateway",
    category: "vpn",
    paths: ["/vpn/index.html", "/logon/LogonPoint/tmindex.html"],
    body: [/netscaler|citrix gateway|citrix adc|ns_gui|vpn\/index\.html/i],
    headers: [{ name: "set-cookie", re: /NSC_|pwcount|NSC_AAAC/i }],
    cert: [/netscaler|citrix/i],
    version: [],
    kevVendor: /citrix/i,
    kevProducts: /netscaler|citrix (adc|gateway)|application delivery controller/i,
  },
  {
    id: "ivanti-connect-secure",
    vendor: "Ivanti",
    product: "Connect Secure / Pulse",
    category: "vpn",
    paths: ["/dana-na/auth/url_default/welcome.cgi", "/dana-na/"],
    body: [/pulse secure|ivanti|dana-na|welcome\.cgi|connect secure/i],
    headers: [{ name: "set-cookie", re: /DSID|DSSignInURL|DSLastAccess/i }],
    cert: [/pulse secure|ivanti/i],
    version: [],
    kevVendor: /ivanti|pulse/i,
    kevProducts: /connect secure|pulse connect secure|policy secure/i,
  },
  {
    id: "cisco-asa-anyconnect",
    vendor: "Cisco",
    product: "ASA / AnyConnect",
    category: "vpn",
    paths: ["/+CSCOE+/logon.html", "/+CSCOE+/logon.html?fcadbadd=1"],
    body: [/ssl vpn service|webvpn|CSCOE|anyconnect/i],
    headers: [{ name: "set-cookie", re: /webvpn|webvpnlogin|webvpnPindex/i }],
    cert: [/cisco|\bASA\b/i],
    version: [],
    kevVendor: /cisco/i,
    kevProducts: /adaptive security appliance|\basa\b|anyconnect|secure firewall|firepower/i,
  },
  {
    id: "sonicwall-sma",
    vendor: "SonicWall",
    product: "SMA / SonicOS SSL-VPN",
    category: "vpn",
    paths: ["/auth.html", "/cgi-bin/welcome"],
    body: [/sonicwall|netextender|sonicui|virtualoffice/i],
    headers: [{ name: "server", re: /sonicwall/i }],
    cert: [/sonicwall/i],
    version: [],
    kevVendor: /sonicwall/i,
    kevProducts: /\bsma\b|sonicos|sslvpn/i,
  },
  {
    id: "checkpoint-remote-access",
    vendor: "Check Point",
    product: "Remote Access VPN",
    category: "vpn",
    paths: ["/sslvpn/Login/Login", "/Login/Login"],
    body: [/check point|connectra|sslvpn\/login|cpyews/i],
    headers: [{ name: "set-cookie", re: /CPCVPN_BASE|cpcvpn/i }],
    cert: [/check point/i],
    version: [],
    kevVendor: /check point/i,
    kevProducts: /quantum|gaia|security gateway|multiple products/i,
  },
];

// One passive probe response (a GET to a login-portal path), or the homepage.
export type EdgeProbe = { path: string; status: number; headers: Record<string, string>; body: string };

// The outside-in signals for one target, all passively gathered. certSubject/certIssuer come from the
// TLS handshake the posture sweep already performs; the probes are passive GETs.
export type EdgeSignals = {
  host: string;
  probes: EdgeProbe[];
  certSubject: string | null;
  certIssuer: string | null;
};

export type EdgeConfidence = "high" | "low";

export type EdgeFingerprint = {
  sigId: string;
  vendor: string;
  product: string;
  category: "vpn" | "firewall" | "edge";
  version: string | null; // null => not determinable outside-in (never guessed)
  versionDisclosed: boolean;
  // The confidence of this fingerprint. HIGH = a path-gated login-portal+body match (the strongest, hard
  // to match incidentally), or two or more independent signals corroborating each other. LOW = a single
  // weak signal (a TLS-cert token or a lone response-header cookie), which can match incidentally and is
  // NOT enough on its own to confidently NAME a vendor. The resolver uses this to avoid asserting a
  // confident, named, high-severity vendor exposure the evidence does not support.
  confidence: EdgeConfidence;
  matchedOn: string[]; // the public signals that identified it (portal path / header / TLS cert)
  // The known-exploited-firmware overlay, attached only on a real KEV vendor/product match. null is the
  // common, honest state (most appliances do not match a KEV entry, or the catalog is empty).
  knownExploitedFirmware: KnownExploitedFirmware | null;
};

export type KevFirmwareCve = { cveId: string; vulnerabilityName: string; dueDate: Date | null; deadline: KevDeadline; knownRansomwareUse: boolean };

export type KnownExploitedFirmware = {
  cves: KevFirmwareCve[];
  nearestDeadline: KevDeadline; // soonest-due / most-overdue across the matched CVEs
  anyRansomware: boolean;
  // Cites BOTH the fingerprint (edge:<host>:<sigId>) AND each KEV entry (kev:<cveId>).
  derivedFrom: string[];
};

// Pure: identify edge appliances from the outside-in signals. A signature matches on a confident public
// signal only: a reachable login-portal path whose body matches, OR a response-header match, OR a TLS
// cert subject/issuer match. No match yields nothing (honest-unknown), never a fabricated device. KEV is
// NOT consulted here (that needs the catalog); the overlay is attached separately and grounded.
export function fingerprintEdgeDevices(signals: EdgeSignals): EdgeFingerprint[] {
  const cert = `${signals.certSubject ?? ""} ${signals.certIssuer ?? ""}`.trim();
  const out: EdgeFingerprint[] = [];
  for (const sig of EDGE_SIGNATURES) {
    const matchedOn: string[] = [];
    let version: string | null = null;

    // Login-portal path + body: a reachable (status < 400) appliance portal whose body matches a tell.
    for (const probe of signals.probes) {
      if (!sig.paths.includes(probe.path)) continue;
      if (probe.status >= 400) continue;
      if (sig.body.some((re) => re.test(probe.body))) {
        matchedOn.push(`login portal ${probe.path}`);
        for (const vre of sig.version) {
          const m = probe.body.match(vre);
          if (m) version = m[1];
        }
        break;
      }
    }

    // Response headers (any probe): a vendor-specific cookie or server banner.
    for (const probe of signals.probes) {
      for (const h of sig.headers) {
        const v = probe.headers[h.name.toLowerCase()];
        if (v && h.re.test(v)) { matchedOn.push(`response header ${h.name}`); break; }
      }
      if (matchedOn.some((m) => m.startsWith("response header"))) break;
    }

    // TLS certificate subject/issuer.
    if (cert && sig.cert.some((re) => re.test(cert))) matchedOn.push("TLS certificate subject/issuer");

    if (matchedOn.length === 0) continue;
    const matched = [...new Set(matchedOn)];
    // HIGH confidence requires real, vendor-specific corroboration: the path-gated login portal+body match
    // (a generic page at a vendor path does not match its body tell), or two independent signals. A single
    // weak signal (a lone TLS-cert token like "ASA", or a lone header cookie) is LOW: it can match
    // incidentally and is not enough to confidently name a vendor.
    const strong = matched.some((m) => m.startsWith("login portal")) || matched.length >= 2;
    out.push({
      sigId: sig.id,
      vendor: sig.vendor,
      product: sig.product,
      category: sig.category,
      version,
      versionDisclosed: version != null,
      confidence: strong ? "high" : "low",
      matchedOn: matched,
      knownExploitedFirmware: null,
    });
  }
  return out;
}

// A stored KEV catalog row, just the fields the firmware correlation needs.
export type KevRow = { cveId: string; vulnerabilityName: string; vendorProject: string; product: string; dueDate: Date | null; knownRansomwareUse: boolean };

// Correlate one fingerprint against the KEV catalog by VENDOR/PRODUCT (not a CVE in a finding). A match
// is grounded: the KEV row's vendorProject matches the family's kevVendor AND its product matches the
// family's kevProducts. Honest framing only; this is never a confirmed-vulnerable claim.
export function correlateKnownExploitedFirmware(host: string, fp: EdgeFingerprint, kev: KevRow[], now: Date = new Date()): KnownExploitedFirmware | null {
  const sig = EDGE_SIGNATURES.find((s) => s.id === fp.sigId);
  if (!sig) return null;
  const matches = kev.filter((k) => sig.kevVendor.test(k.vendorProject) && sig.kevProducts.test(k.product));
  if (matches.length === 0) return null;
  const cves: KevFirmwareCve[] = matches
    .map((k) => ({ cveId: k.cveId, vulnerabilityName: k.vulnerabilityName, dueDate: k.dueDate, deadline: kevDeadline(k.dueDate, now), knownRansomwareUse: k.knownRansomwareUse }))
    // Most urgent first: overdue / soonest-due, then ransomware-flagged, then by id.
    .sort((a, b) => (a.deadline?.daysToDue ?? Number.POSITIVE_INFINITY) - (b.deadline?.daysToDue ?? Number.POSITIVE_INFINITY) || Number(b.knownRansomwareUse) - Number(a.knownRansomwareUse) || a.cveId.localeCompare(b.cveId));
  return {
    cves,
    nearestDeadline: cves[0]?.deadline ?? null,
    anyRansomware: cves.some((c) => c.knownRansomwareUse),
    derivedFrom: [`edge:${host}:${fp.sigId}`, ...cves.map((c) => `kev:${c.cveId}`)],
  };
}

// Attach the known-exploited-firmware overlay to each fingerprint from the stored KEV catalog. Reads the
// catalog once; honest-empty (overlay null) when nothing matches.
export async function attachKnownExploitedFirmware(host: string, fps: EdgeFingerprint[], now: Date = new Date()): Promise<EdgeFingerprint[]> {
  if (fps.length === 0) return fps;
  const rows = await prisma.kevEntry.findMany({ select: { cveId: true, vulnerabilityName: true, vendorProject: true, product: true, dueDate: true, knownRansomwareUse: true } });
  return fps.map((fp) => ({ ...fp, knownExploitedFirmware: correlateKnownExploitedFirmware(host, fp, rows, now) }));
}

export type EdgeSiteStatus = "found" | "clean" | "unavailable";

export type EdgeScanDeps = {
  // Injectable passive fetcher (like nuclei-scan): returns the response for a path, or null when
  // unreachable. The default does a passive GET only.
  fetchUrl?: (url: string) => Promise<{ status: number; headers: Record<string, string>; body: string } | null>;
  now?: Date;
};

async function fetchUrlDefault(url: string) {
  try {
    const res = await fetch(url, { headers: { accept: "*/*", "user-agent": "korrith-edge/1.0" }, signal: AbortSignal.timeout(8000), redirect: "follow" });
    const headers: Record<string, string> = {};
    res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
    return { status: res.status, headers, body: (await res.text()).slice(0, 200_000) };
  } catch {
    return null;
  }
}

// The honest severity for an identified internet-facing management/VPN appliance. Scored consistently
// with exposed-services: a notable attack-surface item (this class is where breaches commonly start),
// medium by default. The KEV known-exploited overlay ranks it up by priority only; it never raises this.
const EDGE_SEVERITY: Severity = "medium";

// Read the TLS certificate subject/issuer from the latest posture.checked event for this site, the same
// handshake the posture sweep already performs. Returns nulls when nothing is recorded (honest, never a
// guess).
async function certFromPosture(orgId: string, siteId: string): Promise<{ subject: string | null; issuer: string | null }> {
  const ev = await prisma.event.findFirst({ where: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: siteId }, orderBy: { createdAt: "desc" }, select: { payload: true } });
  const p = (ev?.payload ?? {}) as Json;
  const tls = (p.tls ?? null) as Json | null;
  const certObj = tls && typeof tls === "object" ? ((tls as Json).cert ?? null) as Json | null : null;
  const issuer = certObj && typeof certObj.issuer === "string" ? certObj.issuer : null;
  const subject = certObj && typeof certObj.subject === "string" ? certObj.subject : null;
  return { subject, issuer };
}

// Build the honest finding recommendation. With a KEV firmware correlation it cites the most-urgent
// known-exploited CVE FIRST (so the KEV deadline ordering and the threat-weighted fusion, both keyed on
// a real KEV CVE in the finding, light up automatically), with HONEST framing: confirm the firmware is
// patched past these, never a confirmed-vulnerable claim. Without a match it is the plain hardening line.
function edgeRecommendation(fp: EdgeFingerprint): string {
  const versionPart = fp.versionDisclosed ? `The disclosed version is ${fp.version}.` : "The firmware version is not determinable outside-in.";
  const harden = `Restrict the management interface to a VPN or known IP ranges, enforce MFA, and keep firmware current.`;
  if (fp.knownExploitedFirmware) {
    const cveList = fp.knownExploitedFirmware.cves.map((c) => c.cveId).slice(0, 6).join(", ");
    const ransom = fp.knownExploitedFirmware.anyRansomware ? " At least one has a known ransomware association." : "";
    return `${fp.vendor} ${fp.product} has known-exploited CVEs on the CISA KEV catalog (${cveList}).${ransom} Outside-in fingerprinting cannot confirm your exact firmware patch level; confirm your firmware is patched past these known-exploited CVEs. ${versionPart} ${harden}`;
  }
  return `An internet-facing ${fp.vendor} ${fp.product} ${fp.category === "vpn" ? "VPN gateway" : fp.category === "firewall" ? "firewall" : "edge device"} was identified; this class is a high-value target where breaches commonly start. ${versionPart} ${harden}`;
}

function edgeTitle(host: string, fp: EdgeFingerprint): string {
  const kind = fp.category === "vpn" ? "VPN gateway" : fp.category === "firewall" ? "firewall" : "edge device";
  return `${host} internet-facing edge appliance: ${fp.vendor} ${fp.product} ${kind} exposed`.slice(0, 200);
}

// The honest, de-amplified finding a fingerprint set resolves to, after the sanity check. The resolver
// never asserts a confident, named, medium exposure the evidence does not support, and never reports a
// contradictory multi-vendor stack on one host as if each vendor were really present.
export type ResolvedEdge = {
  title: string;
  recommendation: string;
  severity: Severity;
  confidence: EdgeConfidence;
  vendor: string | null; // null when the vendor is uncertain (ambiguous multi-vendor match)
  product: string | null;
  category: "vpn" | "firewall" | "edge";
  version: string | null;
  candidates: string[]; // the candidate vendor labels (the matched signatures), for the ambiguous case
  matchedOn: string[];
  knownExploitedFirmware: KnownExploitedFirmware | null; // only on a confident, named appliance
  sigId: string | null;
};

function namedFinding(host: string, fp: EdgeFingerprint): ResolvedEdge {
  return {
    title: edgeTitle(host, fp),
    recommendation: edgeRecommendation(fp),
    severity: EDGE_SEVERITY,
    confidence: "high",
    vendor: fp.vendor,
    product: fp.product,
    category: fp.category,
    version: fp.version,
    candidates: [fp.vendor],
    matchedOn: fp.matchedOn,
    knownExploitedFirmware: fp.knownExploitedFirmware,
    sigId: fp.sigId,
  };
}

// A single, weak signal: an appliance signal is present but it is not enough to confidently name a vendor.
// Honest framing, capped severity, and NO confident known-exploited claim (the vendor is not confirmed).
function lowConfidenceSingle(host: string, fp: EdgeFingerprint): ResolvedEdge {
  const signal = fp.matchedOn[0] ?? "a single weak signal";
  return {
    title: `${host} possible internet-facing edge appliance (vendor uncertain, low confidence)`.slice(0, 200),
    recommendation: `An internet-facing edge appliance signal was detected, but the outside-in evidence is weak (only ${signal}), which can match incidentally. It tentatively suggests ${fp.vendor} ${fp.product}, but the vendor is NOT confirmed and no known-exploited-firmware claim is made. Confirm what the appliance is (and that its management interface is restricted to a VPN or known IP ranges, with MFA and current firmware) before treating this as a specific vendor exposure.`,
    severity: "low",
    confidence: "low",
    vendor: null,
    product: null,
    category: fp.category,
    version: null,
    candidates: [fp.vendor],
    matchedOn: fp.matchedOn,
    knownExploitedFirmware: null,
    sigId: fp.sigId,
  };
}

// An ambiguous multi-vendor match on one host: implausible (a host does not run several different vendor
// VPN gateways at once), so it is a low-confidence signal, never a confident multi-vendor stack. Collapse
// to ONE honest finding listing the candidates, capped severity, no specific-vendor or KEV claim.
function ambiguousFinding(host: string, fps: EdgeFingerprint[]): ResolvedEdge {
  const candidates = [...new Set(fps.map((f) => `${f.vendor} ${f.product}`))];
  const category: ResolvedEdge["category"] = fps.every((f) => f.category === "vpn") ? "vpn" : "edge";
  return {
    title: `${host} internet-facing edge appliance detected; vendor uncertain (ambiguous fingerprint)`.slice(0, 200),
    recommendation: `An internet-facing edge appliance signal was detected, but the outside-in fingerprint is ambiguous: it matched signatures for multiple vendors (${candidates.join("; ")}). One host does not run all of these at once, so this is a low-confidence signal, NOT a confirmed multi-vendor stack and NOT a specific mass-exploited-VPN claim. Treat it as an unidentified internet-facing edge appliance pending confirmation: identify the real appliance, restrict its management interface to a VPN or known IP ranges, enforce MFA, and keep firmware current. No specific vendor or known-exploited-firmware claim is made until the vendor is confirmed.`,
    severity: "low",
    confidence: "low",
    vendor: null,
    product: null,
    category,
    version: null,
    candidates,
    matchedOn: [...new Set(fps.flatMap((f) => f.matchedOn))],
    knownExploitedFirmware: null,
    sigId: null,
  };
}

// Resolve the raw fingerprints into honest findings. The sanity check: assert a confident, named appliance
// only on real, vendor-specific evidence; never report a contradictory multi-vendor stack on one host with
// high confidence; frame weak or ambiguous evidence as a lower-confidence signal at a capped severity; and
// preserve a genuinely-evidenced appliance exactly. Pure and exported for the test.
export function resolveEdgeFindings(host: string, fingerprints: EdgeFingerprint[]): ResolvedEdge[] {
  if (fingerprints.length === 0) return [];
  // One signature => one vendor (signatures are vendor-distinct), so a single fingerprint is no contradiction.
  if (fingerprints.length === 1) {
    const fp = fingerprints[0];
    return [fp.confidence === "high" ? namedFinding(host, fp) : lowConfidenceSingle(host, fp)];
  }
  // Two or more fingerprints => two or more different vendors on one host: a contradiction.
  const highs = fingerprints.filter((f) => f.confidence === "high");
  // Exactly one strong vendor among weak contradictors: keep the strong one, drop the weak over-matches.
  if (highs.length === 1) return [namedFinding(host, highs[0])];
  // Otherwise (multiple strong different vendors, or all weak): honestly ambiguous, never a confident stack.
  return [ambiguousFinding(host, fingerprints)];
}

// Run the edge-device fingerprint against one site. Honest: unavailable when no portal could be fetched
// and there is no cert signal, clean when reachable but nothing identified, found on an identification.
export async function runEdgeDeviceForSite(orgId: string, site: { id: string; host: string }, deps: EdgeScanDeps = {}): Promise<{ status: EdgeSiteStatus; fingerprints: EdgeFingerprint[] }> {
  const fetchUrl = deps.fetchUrl ?? fetchUrlDefault;
  const now = deps.now ?? new Date();
  const host = site.host.split(":")[0].trim().toLowerCase();

  const paths = [...new Set(EDGE_SIGNATURES.flatMap((s) => s.paths))];
  const probes: EdgeProbe[] = [];
  let anyReachable = false;
  for (const path of paths) {
    const resp = await fetchUrl(`https://${host}${path}`);
    if (resp == null) continue;
    anyReachable = true;
    probes.push({ path, status: resp.status, headers: resp.headers, body: resp.body });
  }

  const cert = await certFromPosture(orgId, site.id);
  // No portal reachable AND no TLS cert signal: honest unavailable (no clean bill implied).
  if (!anyReachable && !cert.subject && !cert.issuer) {
    await recordEdgeFindings(orgId, site.id, host, "unavailable", []);
    return { status: "unavailable", fingerprints: [] };
  }

  const base = fingerprintEdgeDevices({ host, probes, certSubject: cert.subject, certIssuer: cert.issuer });
  const fingerprints = await attachKnownExploitedFirmware(host, base, now);
  const status: EdgeSiteStatus = fingerprints.length ? "found" : "clean";
  await recordEdgeFindings(orgId, site.id, host, status, fingerprints);
  return { status, fingerprints };
}

async function recordEdgeFindings(orgId: string, siteId: string, host: string, status: EdgeSiteStatus, fingerprints: EdgeFingerprint[]): Promise<void> {
  // The sanity check: resolve the raw fingerprints into honest findings (no confident multi-vendor stack,
  // a capped lower-confidence framing for weak/ambiguous evidence, a genuinely-evidenced appliance kept).
  const resolved = resolveEdgeFindings(host, fingerprints);
  const ev = await recordEvent({
    orgId, source: EDGE_AGENT, type: EDGE_EVENT, severity: "info", entityType: "site", entityId: siteId,
    payload: {
      domain: host,
      status,
      appliances: resolved.map((r) => ({
        sigId: r.sigId, vendor: r.vendor ?? "uncertain", product: r.product ?? "ambiguous", category: r.category,
        version: r.version, versionDisclosed: r.version != null, matchedOn: r.matchedOn,
        confidence: r.confidence, candidates: r.candidates,
        knownExploited: r.knownExploitedFirmware != null,
        kevCves: r.knownExploitedFirmware?.cves.map((c) => c.cveId) ?? [],
        ransomware: r.knownExploitedFirmware?.anyRansomware ?? false,
      })),
    },
  });

  const findings: CapabilityFindingInput[] = resolved.map((r) => ({
    title: r.title,
    severity: r.severity,
    recommendation: r.recommendation,
  }));

  await reconcileCapabilityFindings(orgId, { sourceAgent: EDGE_AGENT, entityType: "site", entityId: siteId }, { scanRan: status !== "unavailable", findings, scanEventId: ev.id });
}

export async function runEdgeDeviceScan(orgId: string, opts: { clientId?: string; fetchUrl?: EdgeScanDeps["fetchUrl"]; now?: Date } = {}): Promise<void> {
  const sites = await prisma.site.findMany({ where: { orgId, domain: { isNot: null }, ...(opts.clientId ? { clientId: opts.clientId } : {}) }, select: { id: true, domain: { select: { name: true } } } });
  for (const s of sites) {
    if (!s.domain?.name) continue;
    try {
      await runEdgeDeviceForSite(orgId, { id: s.id, host: s.domain.name }, { fetchUrl: opts.fetchUrl, now: opts.now });
    } catch {
      // never let one site break the sweep
    }
  }
}

export type EdgeApplianceRow = { domain: string; vendor: string; product: string; category: string; version: string | null; confidence: EdgeConfidence; candidates: string[]; knownExploited: boolean; ransomware: boolean; kevCves: string[] };

export type EdgeScopeState = {
  state: "live" | "not-applicable" | "unavailable" | "available";
  sitesScanned: number;
  applianceCount: number;
  knownExploitedCount: number; // appliances with a known-exploited-firmware correlation
  appliances: EdgeApplianceRow[];
};

// The scope-aware state for the coverage catalog and panels. Reads the latest edge-device.scanned event
// per in-scope site; honest states throughout (no fabrication). Scope-bound: a client carries only its
// own sites.
export async function edgeDeviceScanForScope(orgId: string, scope: ActiveScope): Promise<EdgeScopeState> {
  const empty: EdgeScopeState = { state: "available", sitesScanned: 0, applianceCount: 0, knownExploitedCount: 0, appliances: [] };
  const sites = await prisma.site.findMany({ where: { orgId, domain: { isNot: null }, ...(scope.kind === "client" ? { clientId: scope.clientId } : {}) }, select: { id: true } });
  const siteIds = sites.map((s) => s.id);
  if (siteIds.length === 0) return empty;
  const events = await prisma.event.findMany({ where: { orgId, source: EDGE_AGENT, type: EDGE_EVENT, entityType: "site", entityId: { in: siteIds } }, orderBy: { createdAt: "desc" } });
  const latest = new Map<string, (typeof events)[number]>();
  for (const e of events) if (!latest.has(e.entityId)) latest.set(e.entityId, e);
  if (latest.size === 0) return empty;

  const appliances: EdgeApplianceRow[] = [];
  let foundCount = 0, unavailableCount = 0, knownExploitedCount = 0;
  for (const ev of latest.values()) {
    const p = (ev.payload ?? {}) as Json;
    const status = p.status === "found" || p.status === "clean" || p.status === "unavailable" ? p.status : "unavailable";
    if (status === "found") foundCount++;
    if (status === "unavailable") unavailableCount++;
    const rows = Array.isArray(p.appliances) ? (p.appliances as Json[]) : [];
    const domain = typeof p.domain === "string" ? p.domain : "";
    for (const a of rows) {
      const knownExploited = Boolean(a.knownExploited);
      if (knownExploited) knownExploitedCount++;
      appliances.push({
        domain,
        vendor: String(a.vendor ?? ""),
        product: String(a.product ?? ""),
        category: String(a.category ?? "edge"),
        version: typeof a.version === "string" ? a.version : null,
        // Legacy events (before the sanity check) carried only confident named appliances, so default high.
        confidence: a.confidence === "low" ? "low" : "high",
        candidates: Array.isArray(a.candidates) ? (a.candidates as unknown[]).map(String) : [],
        knownExploited,
        ransomware: Boolean(a.ransomware),
        kevCves: Array.isArray(a.kevCves) ? (a.kevCves as unknown[]).map(String) : [],
      });
    }
  }
  const state: EdgeScopeState["state"] = foundCount > 0 ? "live" : unavailableCount === latest.size ? "unavailable" : "not-applicable";
  // A scope that ran and reached domains but identified nothing is still "live" coverage (the scan ran);
  // reserve not-applicable for nothing identified, unavailable for nothing reachable.
  const finalState = state === "not-applicable" && unavailableCount < latest.size ? "live" : state;
  return { state: finalState, sitesScanned: latest.size, applianceCount: appliances.length, knownExploitedCount, appliances: appliances.sort((a, b) => a.domain.localeCompare(b.domain) || a.vendor.localeCompare(b.vendor)) };
}
