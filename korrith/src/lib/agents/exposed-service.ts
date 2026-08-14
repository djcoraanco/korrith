import type { Severity } from "@prisma/client";

import { endoflifeSlug, enrichEol, type EolStatusKind } from "@/lib/agents/eol";
import { enrichCveFindings, isCveId, kevEpssBadge, type EpssScore } from "@/lib/agents/kev-epss";

/*
 * Exposed-service deepening: turn a bare "port open" into a real outside-in assessment.
 * For each flagged exposed port we passively fingerprint the service and version from the
 * banner or handshake ONLY (no auth, no payloads), match the version against known CVEs
 * (fed through the same KEV/EPSS prioritization as any other CVE), flag end-of-life
 * versions via the endoflife.date path, and read the weak/default-credential posture,
 * which is AUTHORIZATION-GATED and off by default (active credential testing is a Layer 3
 * boundary). Honest states throughout: a version that is not disclosed reads "version not
 * disclosed", never a guess; a feed that is unavailable reads unavailable, never clean.
 */

// Map a probed port/service to its endoflife.date product and a fingerprint matcher.
const SERVICE_DEFS: Record<string, { product: string; eolSlug: string | null; re: RegExp[] }> = {
  ssh: { product: "OpenSSH", eolSlug: "openssh", re: [/openssh[_/ ]([0-9]+\.[0-9]+(?:p[0-9]+)?(?:\.[0-9]+)?)/i] },
  ftp: { product: "vsftpd", eolSlug: null, re: [/vsftpd\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i, /proftpd\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i, /filezilla server\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i] },
  mysql: { product: "mysql", eolSlug: "mysql", re: [/([0-9]+\.[0-9]+\.[0-9]+)(?:-([0-9a-z.]+))?/i] },
  postgres: { product: "postgresql", eolSlug: "postgresql", re: [/postgresql\s+([0-9]+(?:\.[0-9]+)?)/i] },
};

export type ServiceFingerprint = {
  service: string;
  product: string | null;
  version: string | null; // null => version not disclosed (never guessed)
  source: string; // how it was read (banner / handshake / not disclosed)
};

// Pure: fingerprint the service and version from a passively-read banner. A banner that
// discloses no version yields version: null ("version not disclosed"), never a guess.
export function fingerprintService(service: string, banner: string | null): ServiceFingerprint {
  const def = SERVICE_DEFS[service];
  const product = def?.product ?? null;
  if (!banner || !banner.trim()) {
    return { service, product, version: null, source: "no banner (version not disclosed)" };
  }
  const clean = banner.replace(/[^\x20-\x7e]+/g, " ").trim();
  if (def) {
    for (const re of def.re) {
      const m = clean.match(re);
      if (m) return { service, product, version: m[1], source: service === "mysql" ? "handshake" : "banner" };
    }
  }
  return { service, product, version: null, source: "banner did not disclose a version" };
}

export type ExposedCve = { id: string; severity: Severity; onKev: boolean; epss: EpssScore | null; badge: string };

export type ExposedServiceAssessment = {
  port: number;
  service: string;
  risk: string;
  product: string | null;
  version: string | null;
  versionDisclosed: boolean;
  fingerprintSource: string;
  // EOL of the fingerprinted version against endoflife.date.
  eol: { kind: EolStatusKind | "not-assessed"; reason: string | null; eolDate: string | null; latestCycle: string | null };
  // CVEs matched to the version, enriched with the same KEV/EPSS prioritization as any CVE.
  cves: ExposedCve[];
  cveState: "found" | "clean" | "unavailable" | "not-applicable";
  cveReason: string | null;
  // Weak/default-credential posture. AUTHORIZATION-GATED and off by default. We never
  // attempt credentials without explicit signed authorization for the asset.
  credentialPosture: "not-assessed-authorization-required" | "authorized-not-implemented";
};

export type ServiceCveLookup = (product: string, version: string) => Promise<{ id: string; severity: Severity }[] | null>;

export type AssessExposedPortOpts = {
  // Injectable CVE source. Returns the matching CVEs, or null when no CVE database is
  // configured/reachable (degrades honestly to unavailable, never a fabricated clean).
  fetchCves?: ServiceCveLookup;
  fetchEol?: (slug: string) => Promise<{ raw: string | null; reason: string | null }>;
  fetchKev?: () => Promise<{ raw: string | null; reason: string | null }>;
  fetchEpss?: (cveIds: string[]) => Promise<{ raw: string | null; reason: string | null }>;
  // Explicit, signed authorization for the active weak-credential test on THIS asset.
  // Off by default. When false we never attempt credentials.
  authorizedForCredentialTest?: boolean;
  now?: Date;
};

// Deepen one exposed port into a real assessment from its passively-read banner.
export async function assessExposedPort(
  port: number,
  service: string,
  risk: string,
  banner: string | null,
  opts: AssessExposedPortOpts = {}
): Promise<ExposedServiceAssessment> {
  const now = opts.now ?? new Date();
  const fp = fingerprintService(service, banner);
  const versionDisclosed = fp.version != null;

  // EOL via the endoflife.date path (only when a version was disclosed and a slug exists).
  let eol: ExposedServiceAssessment["eol"] = { kind: "not-assessed", reason: versionDisclosed ? null : "version not disclosed", eolDate: null, latestCycle: null };
  if (versionDisclosed && fp.product && endoflifeSlug(fp.product) && opts.fetchEol) {
    // Normalize the version to its numeric core for cycle matching (e.g. OpenSSH "7.4p1"
    // matches the endoflife.date cycle "7.4"); the real version is kept for display.
    const numeric = fp.version!.match(/^[0-9]+(?:\.[0-9]+)*/)?.[0] ?? fp.version!;
    const enr = await enrichEol([{ product: fp.product, version: numeric, source: fp.source, raw: banner ?? "" }], { fetchEol: opts.fetchEol, now });
    const item = enr.items[0];
    if (!enr.available) eol = { kind: "not-assessed", reason: enr.reason ?? "endoflife.date unavailable", eolDate: null, latestCycle: null };
    else if (item) {
      const kind: EolStatusKind | "not-assessed" = item.status === "not-disclosed" ? "not-assessed" : item.status;
      eol = { kind, reason: kind === "not-assessed" ? "version not disclosed" : null, eolDate: item.eolDate, latestCycle: item.latestCycle };
    }
  }

  // CVEs: only meaningful with a disclosed version; degrade honestly when no DB is set.
  let cves: ExposedCve[] = [];
  let cveState: ExposedServiceAssessment["cveState"] = "not-applicable";
  let cveReason: string | null = versionDisclosed ? null : "version not disclosed, so no CVE match is asserted";
  if (versionDisclosed && fp.product) {
    if (!opts.fetchCves) {
      cveState = "unavailable";
      cveReason = "no CVE database configured for exposed-service matching";
    } else {
      const raw = await opts.fetchCves(fp.product, fp.version!);
      if (raw == null) {
        cveState = "unavailable";
        cveReason = "the CVE database was unreachable this sweep; no clean bill implied";
      } else {
        const ids = raw.map((c) => c.id).filter(isCveId);
        // Feed the matched CVEs through the SAME KEV/EPSS prioritization as any CVE.
        const enr = ids.length ? await enrichCveFindings(ids, { fetchKev: opts.fetchKev, fetchEpss: opts.fetchEpss }) : null;
        cves = raw
          .filter((c) => isCveId(c.id))
          .map((c) => {
            const e = enr?.byId[c.id];
            return { id: c.id, severity: c.severity, onKev: e?.onKev ?? false, epss: e?.epss ?? null, badge: kevEpssBadge(e, enr?.epssAvailable ?? false) };
          })
          .sort((a, b) => (b.onKev ? 1 : 0) - (a.onKev ? 1 : 0) || (b.epss?.probability ?? 0) - (a.epss?.probability ?? 0));
        cveState = cves.length ? "found" : "clean";
        cveReason = cves.length ? null : "no known CVE matched the fingerprinted version";
      }
    }
  }

  return {
    port,
    service,
    risk,
    product: fp.product,
    version: fp.version,
    versionDisclosed,
    fingerprintSource: fp.source,
    eol,
    cves,
    cveState,
    cveReason,
    // The active weak-credential test is a Layer 3 boundary: never run without explicit
    // signed authorization for this asset. Off by default reads "not assessed".
    credentialPosture: opts.authorizedForCredentialTest ? "authorized-not-implemented" : "not-assessed-authorization-required",
  };
}

// A short, honest one-line summary of an exposed-service assessment, for the finding
// evidence and the panel/report. Remediation is built separately (kept distinct).
export function exposedServiceSummary(a: ExposedServiceAssessment): string {
  const ver = a.versionDisclosed ? `${a.product ?? a.service} ${a.version}` : `${a.product ?? a.service} (version not disclosed)`;
  const eolPart = a.eol.kind === "eol" ? `, END OF LIFE${a.eol.eolDate ? ` since ${a.eol.eolDate}` : ""}` : a.eol.kind === "outdated" ? `, outdated (latest ${a.eol.latestCycle ?? "?"})` : a.eol.kind === "not-assessed" ? "" : "";
  const cvePart =
    a.cveState === "found" ? `, ${a.cves.length} known CVE${a.cves.length === 1 ? "" : "s"}${a.cves.some((c) => c.onKev) ? " (on CISA KEV)" : ""}` : a.cveState === "unavailable" ? ", CVE match unavailable" : a.cveState === "clean" ? ", no known CVE" : "";
  return `${a.service}:${a.port} ${ver}${eolPart}${cvePart}`;
}

// The honest weak-credential posture line (authorization-gated).
export function credentialPostureLine(a: ExposedServiceAssessment): string {
  return a.credentialPosture === "not-assessed-authorization-required"
    ? "weak/default credentials: not assessed (authorization required). Active credential testing is a Layer 3 boundary and runs only with explicit signed authorization for this asset."
    : "weak/default credentials: authorized for testing (the active credential check is a Layer 3 capability, not run in this phase).";
}
