import { execFile } from "node:child_process";

import type { Prisma, Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import type { VulnEvidence } from "@/lib/finding-evidence-schema";
import { recordEvent } from "@/lib/events";
import { currentCapabilitySignal } from "@/lib/sweep-abort";
import { buildReachabilityIndex, type ReachabilityLabel } from "@/lib/agents/reachability";
import { enrichCveFindings, cvePriorityScore, kevEpssBadge, isCveId, type CveEnrichment, type EnrichmentResult } from "@/lib/agents/kev-epss";

/*
 * vuln-scan: real software composition analysis (SCA) on the Korrith deployment's
 * own software, the first Layer 2 capability. It scans what is actually reachable
 * and is explicit about coverage:
 *   - the app's own dependency tree, via `npm audit` against the npm advisory
 *     database (real, and available wherever npm and the lockfile are present);
 *   - the container image, via Trivy, when the trivy binary is installed and an
 *     image reference is configured (the production image installs Trivy; the
 *     sandbox cannot fetch the Trivy binary or its vuln DB, so it runs the
 *     dependency-tree scan only and says so).
 *
 * Findings are real (CVE/GHSA id, affected package and version, severity,
 * fixed-version when known) and are recorded as ESTATE-ONLY insights (entityType
 * "platform", entityId orgId), so they surface in the estate Argus, the findings
 * index and the report, and never in any client view. Redaction: only the id,
 * package, version, severity and fixed-version are reported; never source, file
 * contents or secrets. The posture score is unchanged by SCA (the Layer 1 score
 * model has no SCA input yet), so findings are surfaced without moving the score.
 */

export const VULN_SCAN_AGENT = "vuln-scan";

export type ScaFinding = {
  id: string; // GHSA-xxxx or CVE-xxxx
  package: string;
  version: string; // affected range
  severity: Severity;
  fixedVersion: string | null;
  title: string;
  url: string | null;
  cvss: number | null;
  source: "npm-audit" | "trivy";
  // Honest dependency-USAGE context (is the package even used), set during the run from
  // the real dependency tree and a static import scan. NOT an exploitability verdict.
  reachability?: ReachabilityLabel;
  // KEV + EPSS enrichment, set during the run from the cached feeds. onKev is whether the
  // CVE is on the CISA KEV catalog (exploited in the wild); epss is the FIRST.org
  // probability/percentile, or null when the CVE has no EPSS data. Only CVE-bearing
  // findings carry these; never fabricated.
  onKev?: boolean;
  epss?: CveEnrichment["epss"];
};

// The honest outcome of a scan, never conflating clean with failed:
//   found       - a scan ran and found vulnerabilities
//   clean       - a scan ran successfully and found none (a real all-clear)
//   unavailable - no scanner could run (binary missing, DB unreachable, no access)
export type VulnScanStatus = "found" | "clean" | "unavailable";

export type VulnScanResult = {
  findings: ScaFinding[];
  status: VulnScanStatus;
  coverage: { scanned: string[]; notScanned: string[]; scanners: string[] };
};

function npmSeverity(s: string): Severity {
  switch ((s || "").toLowerCase()) {
    case "critical": return "critical";
    case "high": return "high";
    case "moderate": return "medium";
    case "low": return "low";
    default: return "info";
  }
}

function idFromUrl(url: string | undefined, fallback: string): string {
  if (!url) return fallback;
  const m = /\/(GHSA-[0-9a-z-]+|CVE-\d{4}-\d+)/i.exec(url);
  return m ? m[1] : fallback;
}

// The version that fixes a vulnerable semver range: the upper bound of a "<X"
// clause (for "<8.5.10" the fix is 8.5.10; for ">=5.0.0-beta.0 <5.0.0-beta.30"
// it is 5.0.0-beta.30). A "<=" bound or an open-ended range yields no derivable
// fix. This is the per-advisory patched version, read from the advisory's own
// range rather than npm's whole-tree fixAvailable (which can point at a different
// parent package and a wrong major).
export function fixedVersionFromRange(range: string | null | undefined): string | null {
  if (!range) return null;
  let fix: string | null = null;
  const re = /<(?!=)\s*([0-9][\w.\-+]*)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(range))) fix = m[1];
  return fix;
}

// Parse `npm audit --json` (v2 schema) into well-formed SCA findings. Pure and
// exported so the mapping is tested against real scanner output without a network.
export function parseNpmAudit(raw: string): ScaFinding[] {
  let data: { vulnerabilities?: Record<string, unknown> };
  try {
    data = JSON.parse(raw);
  } catch {
    return [];
  }
  const vulns = data.vulnerabilities ?? {};
  const out: ScaFinding[] = [];
  const seen = new Set<string>();
  for (const [pkg, vRaw] of Object.entries(vulns)) {
    const v = vRaw as Record<string, unknown>;
    // A same-package fixAvailable (name === this package) is npm's authoritative
    // fixed version. When fixAvailable points at a different package (a parent to
    // upgrade), it is NOT this package's fix and must never be reported as such
    // (that is how "postcss fix 9.3.3" happened: 9.3.3 is a `next` version).
    const fixAvail = v.fixAvailable;
    const samePackageFix =
      fixAvail && typeof fixAvail === "object" && (fixAvail as Record<string, unknown>).name === pkg && typeof (fixAvail as Record<string, unknown>).version === "string"
        ? String((fixAvail as Record<string, unknown>).version)
        : null;
    const via = Array.isArray(v.via) ? v.via : [];
    for (const adv of via) {
      if (!adv || typeof adv !== "object") continue; // string entries are transitive links, not advisories
      const a = adv as Record<string, unknown>;
      const url = typeof a.url === "string" ? a.url : null;
      const id = idFromUrl(url ?? undefined, typeof a.source === "number" || typeof a.source === "string" ? `NPM-${a.source}` : `NPM-${pkg}`);
      const key = `${pkg}:${id}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const cvssObj = a.cvss && typeof a.cvss === "object" ? (a.cvss as Record<string, unknown>) : null;
      const cvss = cvssObj && typeof cvssObj.score === "number" && cvssObj.score > 0 ? cvssObj.score : null;
      // Affected range and fixed version come from the advisory itself; fall back
      // to npm's fixAvailable only when it is the same package.
      const advRange = typeof a.range === "string" ? a.range : typeof v.range === "string" ? v.range : "*";
      const fixedVersion = fixedVersionFromRange(advRange) ?? samePackageFix;
      out.push({
        id,
        package: pkg,
        version: advRange,
        severity: npmSeverity(typeof a.severity === "string" ? a.severity : typeof v.severity === "string" ? v.severity : "info"),
        fixedVersion,
        title: typeof a.title === "string" ? a.title : `Known vulnerability in ${pkg}`,
        url,
        cvss,
        source: "npm-audit",
      });
    }
  }
  return out;
}

function trivySeverity(s: string): Severity {
  switch ((s || "").toUpperCase()) {
    case "CRITICAL": return "critical";
    case "HIGH": return "high";
    case "MEDIUM": return "medium";
    case "LOW": return "low";
    default: return "info";
  }
}

// Parse `trivy fs|image --format json` output into well-formed SCA findings. This
// is the production path (the image installs Trivy); pure and exported so the
// mapping is tested against representative Trivy output without the binary.
export function parseTrivy(raw: string): ScaFinding[] {
  let data: { Results?: Array<{ Vulnerabilities?: Array<Record<string, unknown>> }> };
  try {
    data = JSON.parse(raw);
  } catch {
    return [];
  }
  const out: ScaFinding[] = [];
  const seen = new Set<string>();
  for (const result of data.Results ?? []) {
    for (const vRaw of result.Vulnerabilities ?? []) {
      const v = vRaw as Record<string, unknown>;
      const id = typeof v.VulnerabilityID === "string" ? v.VulnerabilityID : null;
      const pkg = typeof v.PkgName === "string" ? v.PkgName : null;
      if (!id || !pkg) continue;
      const key = `${pkg}:${id}`;
      if (seen.has(key)) continue;
      seen.add(key);
      let cvss: number | null = null;
      const cvssObj = v.CVSS && typeof v.CVSS === "object" ? (v.CVSS as Record<string, unknown>) : null;
      if (cvssObj) {
        for (const src of Object.values(cvssObj)) {
          const score = src && typeof src === "object" ? (src as Record<string, unknown>).V3Score : null;
          if (typeof score === "number") { cvss = score; break; }
        }
      }
      out.push({
        id,
        package: pkg,
        version: typeof v.InstalledVersion === "string" ? v.InstalledVersion : "*",
        severity: trivySeverity(typeof v.Severity === "string" ? v.Severity : "unknown"),
        fixedVersion: typeof v.FixedVersion === "string" && v.FixedVersion ? v.FixedVersion : null,
        title: typeof v.Title === "string" ? v.Title : `Known vulnerability in ${pkg}`,
        url: typeof v.PrimaryURL === "string" ? v.PrimaryURL : null,
        cvss,
        source: "trivy",
      });
    }
  }
  return out;
}

// Default command runner: `npm audit --json` in the app root. npm exits non-zero
// when vulnerabilities are found, which is expected, so we read stdout regardless.
function defaultNpmAudit(cwd: string): Promise<string> {
  return new Promise((resolve) => {
    execFile("npm", ["audit", "--json"], { cwd, timeout: 60_000, maxBuffer: 16 * 1024 * 1024 }, (_err, stdout) => {
      resolve(stdout || "{}");
    });
  });
}

// Is the Trivy binary available? (Installed in the production image; absent in
// the sandbox, where the release binary and its DB cannot be fetched.)
function trivyAvailable(): Promise<boolean> {
  return new Promise((resolve) => {
    execFile("trivy", ["--version"], { timeout: 8000 }, (err) => resolve(!err));
  });
}

// Default Trivy runner: a filesystem dependency scan, plus a container-image scan
// when an image reference is configured. Never throws; returns "" on failure.
function defaultTrivy(args: string[]): Promise<string> {
  return new Promise((resolve) => {
    execFile("trivy", args, { timeout: 180_000, maxBuffer: 64 * 1024 * 1024, signal: currentCapabilitySignal() }, (_err, stdout) => {
      resolve(stdout || "");
    });
  });
}

// A scanner only counts as having RUN when its output is the shape it produces on
// a successful run. A clean run still has these keys (empty); a failed run (binary
// missing, DB unreachable, an error) does not, so we never read failure as clean.
function npmAuditRan(raw: string): boolean {
  try {
    const d = JSON.parse(raw) as Record<string, unknown>;
    return Boolean(d) && typeof d.vulnerabilities === "object" && d.vulnerabilities !== null;
  } catch {
    return false;
  }
}
function trivyRan(raw: string): boolean {
  try {
    const d = JSON.parse(raw) as Record<string, unknown>;
    return Boolean(d) && Array.isArray((d as { Results?: unknown }).Results);
  } catch {
    return false;
  }
}

function mergeFindings(into: ScaFinding[], more: ScaFinding[]): void {
  const seen = new Set(into.map((f) => `${f.package}:${f.id}`));
  for (const f of more) {
    const k = `${f.package}:${f.id}`;
    if (seen.has(k)) continue;
    seen.add(k);
    into.push(f);
  }
}

export async function runVulnScan(
  orgId: string,
  opts: {
    cwd?: string;
    runNpmAudit?: (cwd: string) => Promise<string>;
    runTrivy?: (args: string[]) => Promise<string>;
    skipTrivy?: boolean;
    // Injectable KEV/EPSS fetchers so tests use fixtures, never the live network.
    fetchKev?: () => Promise<{ raw: string | null; reason: string | null }>;
    fetchEpss?: (cveIds: string[]) => Promise<{ raw: string | null; reason: string | null }>;
    // When false, run and RETURN findings but do NOT persist (the CI shift-left gate, transient PR-ref scan).
    persist?: boolean;
  } = {}
): Promise<VulnScanResult> {
  const cwd = opts.cwd ?? process.cwd();
  const runNpmAudit = opts.runNpmAudit ?? defaultNpmAudit;
  const runTrivy = opts.runTrivy ?? defaultTrivy;

  const findings: ScaFinding[] = [];
  const scanned: string[] = [];
  const notScanned: string[] = [];
  const scanners: string[] = [];

  // 1) Dependency tree. In dev (and any env with npm + the lockfile) via npm audit
  //    against the npm advisory database; in the production standalone image npm
  //    is not present, so Trivy's filesystem scan (below) covers the lockfile.
  try {
    const raw = await runNpmAudit(cwd);
    if (npmAuditRan(raw)) {
      mergeFindings(findings, parseNpmAudit(raw));
      scanned.push("app dependency tree (npm advisory database)");
      scanners.push("npm-audit");
    } else {
      notScanned.push("app dependency tree via npm (npm or the lockfile not present in this environment)");
    }
  } catch {
    notScanned.push("app dependency tree via npm (npm not available in this environment)");
  }

  // 2) Trivy: the production scanner. Scans the dependency manifest on the
  //    filesystem (covers the lockfile where npm is absent) and the container
  //    image when one is configured. This is the CVE path, so it DOES need the
  //    online Trivy vuln database (unlike the SBOM inventory and config-posture
  //    misconfig, which do not). It only counts as having run when it returns a
  //    real result; a binary that is present but cannot reach its vuln DB produces
  //    no result and is recorded as not-scanned, never as clean (honest degrade).
  const trivyOk = !opts.skipTrivy && (opts.runTrivy != null || (await trivyAvailable()));
  if (trivyOk) {
    try {
      const fsOut = await runTrivy(["fs", "--quiet", "--format", "json", "--scanners", "vuln", cwd]);
      if (trivyRan(fsOut)) {
        mergeFindings(findings, parseTrivy(fsOut));
        scanned.push("dependency manifest on disk (Trivy fs)");
        scanners.push("trivy");
        const imageRef = process.env.TRIVY_IMAGE_REF;
        if (imageRef) {
          const imgOut = await runTrivy(["image", "--quiet", "--format", "json", "--scanners", "vuln", imageRef]);
          if (trivyRan(imgOut)) {
            mergeFindings(findings, parseTrivy(imgOut));
            scanned.push(`container image ${imageRef} (Trivy image)`);
          } else {
            notScanned.push(`container image ${imageRef} (Trivy image scan produced no result, e.g. the vuln DB was unreachable)`);
          }
        } else {
          notScanned.push("container image (no TRIVY_IMAGE_REF configured)");
        }
      } else {
        notScanned.push("dependency manifest and container image (Trivy ran but produced no result, e.g. the vuln DB was unreachable)");
      }
    } catch {
      notScanned.push("dependency manifest and container image (Trivy failed to run)");
    }
  } else {
    notScanned.push("container image and host images (Trivy not installed in this environment)");
  }

  // Honest outcome: a clean bill requires at least one scanner to have actually
  // run. With no scanner, the state is unavailable, never clean.
  const status: VulnScanStatus = scanners.length === 0 ? "unavailable" : findings.length > 0 ? "found" : "clean";

  // Dependency reachability CONTEXT (is the package even used), from the real dependency
  // tree and a static import scan. This is "is it used", never an exploitability verdict
  // (that is Layer 3).
  const reach = buildReachabilityIndex(cwd);
  for (const f of findings) f.reachability = reach.classify(f.package, true);

  // KEV + EPSS enrichment of the CVE-bearing findings, each feed cached ONCE for the whole
  // CVE set (never per CVE). When a feed is unreachable the enrichment is honest-
  // unavailable for the sweep and the base findings are left intact, never dropped.
  const cveIds = findings.map((f) => f.id).filter(isCveId);
  const enrichment = await enrichCveFindings(cveIds, { fetchKev: opts.fetchKev, fetchEpss: opts.fetchEpss });
  for (const f of findings) {
    const e = enrichment.byId[f.id.toUpperCase()];
    f.onKev = e?.onKev ?? false;
    f.epss = e?.epss ?? null;
  }

  // Recompute the remediation priority: reachability combined with on-KEV, EPSS
  // probability and severity, so a reachable, KEV-listed, high-EPSS CVE sorts to the top.
  findings.sort(
    (a, b) =>
      cvePriorityScore({ reachability: b.reachability, onKev: b.onKev ?? false, epss: b.epss ?? null, severity: b.severity }) -
        cvePriorityScore({ reachability: a.reachability, onKev: a.onKev ?? false, epss: a.epss ?? null, severity: a.severity }) ||
      a.package.localeCompare(b.package)
  );

  if (opts.persist !== false) await recordVulnScanFindings(orgId, findings, status, { scanned, notScanned, scanners }, reach, enrichment);
  return { findings, status, coverage: { scanned, notScanned, scanners } };
}

// Build the capability findings from the SCA results. Pure and exported so the exact text
// AND the structured evidence are unit-testable without a live scan. S4 Stage 1: each finding
// ALSO-writes its already-computed ScaFinding facts as structured `evidence` (a VulnEvidence,
// a superset of what the S2/S3 text extractors parse). The title and recommendation text are
// UNCHANGED (byte-for-byte) so the extractors' text fallback keeps working until S7 reads
// evidence. An absent fact is null in the evidence, never invented, matching the honest text.
export function buildVulnFindingInputs(findings: ScaFinding[], epssAvailable: boolean): CapabilityFindingInput[] {
  const clean = (s: string) => s.replace(/\s*[—–]\s*/g, " - ").replace(/\s{2,}/g, " ").trim();
  return findings.map((f) => {
    const fix = f.fixedVersion ? `Upgrade ${f.package} to ${f.fixedVersion}.` : `No fixed version is published yet; track ${f.id} and mitigate.`;
    const cvss = f.cvss != null ? ` CVSS ${f.cvss}.` : "";
    const reachStr = f.reachability ? ` Reachability context: ${f.reachability} (is the package used, not whether the flaw is exploitable, which is a separate Layer 3 analysis).` : "";
    // The KEV/EPSS badge, only for CVE-bearing findings, from the real enrichment.
    const badge = isCveId(f.id) ? ` Exploitation context: ${kevEpssBadge({ onKev: f.onKev ?? false, epss: f.epss ?? null }, epssAvailable)}.` : "";
    const evidence: VulnEvidence = {
      type: "vuln",
      cve: f.id,
      package: f.package,
      version: f.version,
      fixedVersion: f.fixedVersion ?? null,
      cvss: f.cvss ?? null,
      onKev: f.onKev ?? false,
      epss: f.epss ?? null,
      reachability: f.reachability ?? null,
      source: f.source,
    };
    return {
      title: clean(`${f.id}: ${f.package} ${f.version} (${f.title})`).slice(0, 200),
      severity: f.severity,
      recommendation: clean(`${f.package} ${f.version} is affected by ${f.id} (${f.severity}).${cvss} ${fix}${reachStr}${badge} Control mapping: NIST SP 800-53 SI-2 (flaw remediation), ISO 27001 A.8.8 (technical vulnerability management), CIS Control 7, SOC 2 CC7.1.`),
      evidence: evidence as unknown as Prisma.InputJsonValue,
    };
  });
}

// Record the current SCA findings as estate-only insights and a coverage event.
// Supersedes the prior vuln-scan set first so a re-scan reflects the current state
// (resolved vulns drop out) rather than piling up. Estate-only by construction:
// entityType "platform", entityId orgId, so insightsForClient never returns them.
export async function recordVulnScanFindings(
  orgId: string,
  findings: ScaFinding[],
  status: VulnScanStatus,
  coverage: { scanned: string[]; notScanned: string[]; scanners: string[] },
  reach?: { available: boolean; directCount: number; importedCount: number },
  enrichment?: EnrichmentResult
): Promise<void> {
  // The honest split of findings by reachability (is the package even used), for the
  // priority readout. Never an exploitability count.
  const byReach = findings.reduce((m, f) => {
    const k = f.reachability ?? "reachability unknown";
    return { ...m, [k]: (m[k] ?? 0) + 1 };
  }, {} as Record<string, number>);
  const reachable = findings.filter((f) => f.reachability === "direct, imported").length;
  const epssAvailable = enrichment?.epssAvailable ?? false;

  // The per-CVE enrichment map persisted for the report (badge + roadmap re-rank), and a
  // count of the CVEs on KEV. Only real values; never fabricated.
  const enrichmentById: Record<string, { onKev: boolean; epss: CveEnrichment["epss"] }> = {};
  for (const f of findings) {
    if (isCveId(f.id)) enrichmentById[f.id.toUpperCase()] = { onKev: f.onKev ?? false, epss: f.epss ?? null };
  }

  // The event is recorded FIRST so its id is the proof stored on any finding the Layer
  // 2 verification loop resolves this sweep.
  const ev = await recordEvent({
    orgId,
    source: VULN_SCAN_AGENT,
    type: "sca.scanned",
    severity: "info",
    entityType: "platform",
    entityId: orgId,
    payload: {
      status,
      scanners: coverage.scanners,
      scanned: coverage.scanned,
      notScanned: coverage.notScanned,
      findingCount: findings.length,
      bySeverity: findings.reduce((m, f) => ({ ...m, [f.severity]: (m[f.severity] ?? 0) + 1 }), {} as Record<string, number>),
      // Reachability context (is the package even used), not exploitability.
      byReachability: byReach,
      reachableCount: reachable,
      reachabilityAvailable: reach?.available ?? false,
      directDeps: reach?.directCount ?? 0,
      importedDeps: reach?.importedCount ?? 0,
      // KEV + EPSS enrichment for this sweep (honest availability, never fabricated).
      cveCount: enrichment?.cveCount ?? 0,
      kevCount: enrichment?.kevCount ?? 0,
      enrichmentAttempted: enrichment?.attempted ?? false,
      kevAvailable: enrichment?.kevAvailable ?? false,
      epssAvailable,
      kevReason: enrichment?.kevReason ?? null,
      epssReason: enrichment?.epssReason ?? null,
      enrichmentById,
    },
  });

  const inputs = buildVulnFindingInputs(findings, epssAvailable);

  await reconcileCapabilityFindings(
    orgId,
    { sourceAgent: VULN_SCAN_AGENT, entityType: "platform", entityId: orgId },
    { scanRan: status !== "unavailable", findings: inputs, scanEventId: ev.id }
  );
}

// The latest recorded SCA state for this org, or null when none has ever run.
// Drives the honest agent card: a SUCCESSFUL scan (found or clean) reads "live";
// a scan that could not run reads "unavailable", never live and never clean.
export type VulnScanStateInfo = {
  status: VulnScanStatus;
  findingCount: number;
  scannedAt: Date;
  // Reachability context for the priority readout (is the package even used), never an
  // exploitability count. reachableCount is the directly-imported-direct-dependency
  // CVEs that lead the queue.
  reachableCount: number;
  byReachability: Record<string, number>;
  reachabilityAvailable: boolean;
  directDeps: number;
  importedDeps: number;
  // KEV + EPSS enrichment summary for the SCA readout (honest availability + the real
  // reason when a feed was unavailable). The per-CVE map drives the roadmap badge/rerank.
  cveCount: number;
  kevCount: number;
  enrichmentAttempted: boolean;
  kevAvailable: boolean;
  epssAvailable: boolean;
  kevReason: string | null;
  epssReason: string | null;
  enrichmentById: Record<string, { onKev: boolean; epss: CveEnrichment["epss"] }>;
};
export async function vulnScanState(orgId: string): Promise<VulnScanStateInfo | null> {
  const ev = await prisma.event.findFirst({
    where: { orgId, source: VULN_SCAN_AGENT, type: "sca.scanned" },
    orderBy: { createdAt: "desc" },
    select: { payload: true, createdAt: true },
  });
  if (!ev) return null;
  const p = (ev.payload ?? {}) as Record<string, unknown>;
  const count = typeof p.findingCount === "number" ? p.findingCount : 0;
  const scanners = Array.isArray(p.scanners) ? p.scanners : [];
  // Honest status, with a safe derivation for any event recorded before status
  // was stored: no scanner means unavailable; otherwise found/clean by count.
  const status: VulnScanStatus =
    p.status === "found" || p.status === "clean" || p.status === "unavailable"
      ? p.status
      : scanners.length === 0
        ? "unavailable"
        : count > 0
          ? "found"
          : "clean";
  const byReach = (p.byReachability && typeof p.byReachability === "object" ? p.byReachability : {}) as Record<string, number>;
  const enrById = (p.enrichmentById && typeof p.enrichmentById === "object" && !Array.isArray(p.enrichmentById) ? p.enrichmentById : {}) as Record<string, { onKev: boolean; epss: CveEnrichment["epss"] }>;
  return {
    status,
    findingCount: count,
    scannedAt: ev.createdAt,
    reachableCount: typeof p.reachableCount === "number" ? p.reachableCount : 0,
    byReachability: byReach,
    reachabilityAvailable: p.reachabilityAvailable === true,
    directDeps: typeof p.directDeps === "number" ? p.directDeps : 0,
    importedDeps: typeof p.importedDeps === "number" ? p.importedDeps : 0,
    cveCount: typeof p.cveCount === "number" ? p.cveCount : 0,
    kevCount: typeof p.kevCount === "number" ? p.kevCount : 0,
    enrichmentAttempted: p.enrichmentAttempted === true,
    kevAvailable: p.kevAvailable === true,
    epssAvailable: p.epssAvailable === true,
    kevReason: typeof p.kevReason === "string" ? p.kevReason : null,
    epssReason: typeof p.epssReason === "string" ? p.epssReason : null,
    enrichmentById: enrById,
  };
}

// A successful scan (found or clean) ran for this org. Drives "live where it
// actually ran": false when no scan ran or the scan could not complete.
export async function vulnScanHasRun(orgId: string): Promise<boolean> {
  const s = await vulnScanState(orgId);
  return s != null && s.status !== "unavailable";
}
