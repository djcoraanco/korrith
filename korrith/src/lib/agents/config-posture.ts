import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { scannerRunError, scannerEnv, scannerWorkdir, type ScanRun, asScanRun } from "@/lib/agents/scan-run";
import { currentCapabilitySignal } from "@/lib/sweep-abort";
import { capabilityOfSource } from "@/lib/cyber";

/*
 * config-posture: CIS configuration-posture checks of the estate's OWN host,
 * container and OS configuration, the next Layer 2 capability and a sibling of
 * vuln-scan / secret-scan / sbom / sast (estate-own, estate-only by construction).
 * Where SBOM and vuln-scan look at COMPONENTS and SAST looks at the CODE, this looks
 * at the CONFIGURATION for insecure defaults, over-permissive settings and missing
 * hardening, against CIS Benchmarks.
 *
 * It reuses the Trivy binary already in the image (Trivy misconfiguration scanning),
 * so no new scanner is needed. The production image installs Trivy; the sandbox
 * cannot, so it records the honest "unavailable" state and never a fake clean bill.
 *
 * Each failing check is mapped to the relevant CIS Control, and the findings feed the
 * existing CIS Controls row in the compliance-alignment panel honestly (computed from
 * the real findings via the shared control-map, still a control alignment view, never
 * a certification). Findings are estate-only (entityType "platform"), so a client
 * never sees them; severity is aligned to Korrith's curated scale, the raw Trivy
 * severity never drifts it, and the posture score is unchanged (no Layer 1 graded key).
 */

export const CONFIG_POSTURE_AGENT = "config-posture";

// A DOCUMENTED, JUSTIFIED suppression of a confirmed config-posture false positive, mirroring the SAST
// DOCUMENTED_SUPPRESSIONS pattern: the suppression is surfaced in the capability card and the scan event,
// never silently gone, so the capability shows it honestly. NARROW: it is scoped to a specific (checkId,
// target) pair, so the same check still fires on any other target and any other check still fires here.
// HONESTY: this removes a finding that is KNOWN-SAFE by design (a confirmed false positive), it does not
// hide a real risk; a real config-posture finding (a genuine missing-control AVD check) still surfaces.
export type ConfigSuppression = { checkId: string; target: string; reason: string };

export const CONFIG_DOCUMENTED_SUPPRESSIONS: ConfigSuppression[] = [
  {
    checkId: "AVD-DS-0031",
    target: "Dockerfile",
    reason: "false positive: no secret is baked into any image layer. The image declares NO secret as a build ARG or ENV; every secret is injected at runtime at the deploy boundary (runtime-only env), so nothing sensitive is persisted in a layer. The check's flagged line reference is also stale (it points past the end of the current Dockerfile). Confirmed by the prior Dockerfile-secrets investigation; re-confirm on any Dockerfile change.",
  },
];

// Loose target match: Trivy may report the Dockerfile target as a bare name or a path
// (e.g. ".korrith-config/Dockerfile"). Match by exact name, path suffix, or basename.
function targetMatches(findingTarget: string, suppressionTarget: string): boolean {
  const t = (findingTarget || "").trim();
  const s = suppressionTarget.trim();
  return t === s || t.endsWith(`/${s}`) || t.split("/").pop() === s;
}

// Is this (checkId, target) a documented, justified config-posture suppression? Used to filter the
// confirmed false positive out of the ACTIVE finding set before it is recorded as an insight.
export function isConfigSuppressed(checkId: string, target: string): boolean {
  return CONFIG_DOCUMENTED_SUPPRESSIONS.some((sup) => sup.checkId === checkId && targetMatches(target, sup.target));
}

// Does an INSIGHT (title-encoded as "<checkId>: <title> (<target>...)") correspond to a documented config
// suppression? A grounding guard so a documented-suppressed finding cannot feed the correlation, the
// recommendation engine or a severe narrative as if active, even if a stale pre-suppression insight lingers
// before the next scan reconciles it away. Only config-posture insights are considered.
export function isSuppressedConfigInsight(sourceAgent: string, title: string): boolean {
  if (capabilityOfSource(sourceAgent) !== CONFIG_POSTURE_AGENT) return false;
  return CONFIG_DOCUMENTED_SUPPRESSIONS.some((sup) => title.startsWith(`${sup.checkId}:`) && new RegExp(`(^|[^A-Za-z0-9])${sup.target}([^A-Za-z0-9]|$)`).test(title));
}

export type ConfigFinding = {
  checkId: string; // the Trivy/AVD check id (e.g. AVD-DS-0002)
  title: string;
  severity: Severity; // aligned to the curated scale
  resolution: string; // the scanner's safe remediation text
  cisControl: string; // the CIS Benchmark / Control this maps to
  target: string; // the config target (e.g. Dockerfile), never file contents
  line: number | null;
};

// The honest outcome of a scan, never conflating clean with failed:
//   found       - a scan ran and found misconfigurations
//   clean       - a scan ran successfully and found none (a real all-clear)
//   unavailable - Trivy could not run (binary missing, DB unreachable, error)
export type ConfigStatus = "found" | "clean" | "unavailable";

export type ConfigResult = {
  findings: ConfigFinding[];
  status: ConfigStatus;
  coverage: { scanned: string[]; notScanned: string[]; scanners: string[] };
};

// Align a raw Trivy misconfiguration severity to the curated Korrith scale. We cap
// at "high" so a config scanner never auto-escalates a hardening item to "critical";
// the raw scanner severity cannot drift the scale up.
export function configSeverity(raw: string): Severity {
  switch ((raw || "").toUpperCase()) {
    case "CRITICAL": return "high";
    case "HIGH": return "high";
    case "MEDIUM": return "medium";
    case "LOW": return "low";
    default: return "low";
  }
}

// The CIS Benchmark / Control a misconfiguration maps to, derived honestly from the
// check's provider/type (and an explicit CIS reference when the check carries one).
// This is a mapping for triage, not a certification.
export function cisControlFor(provider: string, references: string[]): string {
  const cisRef = references.find((r) => /cis|benchmark/i.test(r));
  if (cisRef) return `CIS Benchmark (${cisRef.replace(/^https?:\/\//, "").slice(0, 80)})`;
  const p = (provider || "").toLowerCase();
  if (p.includes("docker") || p.includes("container")) return "CIS Docker Benchmark; CIS Control 4 (Secure Configuration)";
  if (p.includes("kubernetes") || p.includes("k8s")) return "CIS Kubernetes Benchmark; CIS Control 4 (Secure Configuration)";
  if (p.includes("aws") || p.includes("azure") || p.includes("google") || p.includes("cloud")) return "CIS Cloud Benchmark; CIS Control 4 (Secure Configuration)";
  return "CIS Control 4 (Secure Configuration of Enterprise Assets and Software)";
}

// Parse `trivy ... --scanners misconfig --format json` output into well-formed
// findings. Pure and exported so the mapping is tested against representative Trivy
// output without the binary. Only FAILING checks become findings; the config file
// CONTENTS are never read (only the check metadata and the cause line number).
export function parseTrivyMisconfig(raw: string): ConfigFinding[] {
  let data: { Results?: Array<Record<string, unknown>> };
  try {
    data = JSON.parse(raw);
  } catch {
    return [];
  }
  const out: ConfigFinding[] = [];
  const seen = new Set<string>();
  for (const result of data.Results ?? []) {
    const target = typeof result.Target === "string" ? result.Target : "config";
    const misconfigs = Array.isArray((result as { Misconfigurations?: unknown }).Misconfigurations)
      ? ((result as { Misconfigurations: Array<Record<string, unknown>> }).Misconfigurations)
      : [];
    for (const mRaw of misconfigs) {
      const m = mRaw as Record<string, unknown>;
      // Only FAILING checks are findings; PASS/EXCEPTION are not.
      if (typeof m.Status === "string" && m.Status.toUpperCase() !== "FAIL") continue;
      const checkId = typeof m.AVDID === "string" && m.AVDID ? m.AVDID : typeof m.ID === "string" ? m.ID : null;
      const title = typeof m.Title === "string" ? m.Title : null;
      if (!checkId || !title) continue;
      const key = `${checkId}:${target}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const cause = m.CauseMetadata && typeof m.CauseMetadata === "object" ? (m.CauseMetadata as Record<string, unknown>) : {};
      const provider = typeof cause.Provider === "string" ? cause.Provider : typeof m.Type === "string" ? m.Type : "";
      const refs = Array.isArray(m.References) ? (m.References as unknown[]).map(String) : [];
      out.push({
        checkId,
        title,
        severity: configSeverity(typeof m.Severity === "string" ? m.Severity : "LOW"),
        resolution: typeof m.Resolution === "string" && m.Resolution.trim() ? m.Resolution.replace(/\s+/g, " ").trim() : "Apply the secure-configuration fix the benchmark recommends.",
        cisControl: cisControlFor(provider, refs),
        target,
        line: typeof cause.StartLine === "number" && cause.StartLine > 0 ? cause.StartLine : null,
      });
    }
  }
  return out;
}

// Extract the file paths Trivy could not read (permission denied) from its stderr,
// so a single unreadable file degrades to a PARTIAL result that names the skipped
// path rather than a total failure or a misleading clean bill. Pure and exported for
// the test. Trivy logs unreadable files as a warning carrying the path and the
// "permission denied" cause.
export function deniedPaths(stderr: string): string[] {
  const out: string[] = [];
  for (const line of (stderr || "").split(/\r?\n/)) {
    if (!/permission denied|cannot open|operation not permitted/i.test(line)) continue;
    // Pull the first filesystem-looking path out of the line.
    const m = /(\/[^\s":]+|[A-Za-z0-9._-]+\/[^\s":]+)/.exec(line.replace(/\[[0-9;]*m/g, ""));
    if (m) out.push(m[1]);
  }
  return [...new Set(out)];
}

// The real, content-free Trivy error for the finding evidence, PRESERVING the exact
// denied path (scannerRunError keeps only the trailing sentence, which can drop the
// path). When a permission-denied path is present it is surfaced verbatim; otherwise
// the distilled stderr is used. Pure and exported for the test.
export function trivyErrorDetail(stderr: string, fallback: string): string {
  const denied = deniedPaths(stderr);
  if (denied.length) return `permission denied reading ${denied.slice(0, 5).join(", ")}`.slice(0, 300);
  return scannerRunError(stderr, fallback);
}

// The infrastructure-as-code directory Trivy misconfiguration scans. The image COPYs
// the real IaC (the Dockerfile, any docker-compose/compose file, and k8s manifests)
// into KORRITH_CONFIG_SCAN_DIR (/app/.korrith-config) so the scan has real config to
// read in the standalone runtime, where the bundle otherwise ships no config files.
// Resolution order: explicit override, then the env the image sets, then the
// conventional in-image path relative to the working directory. Exported for the test.
export function configScanDir(cwd: string, override?: string): string {
  return override ?? process.env.KORRITH_CONFIG_SCAN_DIR ?? path.join(cwd, ".korrith-config");
}

// The recognised infrastructure-as-code files actually present in the scan directory:
// the Dockerfile (or Dockerfile.*), any docker-compose*/compose* YAML, and any YAML
// under the tree (e.g. k8s manifests). Returns relative paths, capped. An EMPTY result
// means there is genuinely nothing to scan, which drives the honest "config files not
// present" unavailable rather than a misleading clean bill over an empty directory.
// Pure (filesystem read only) and exported for the test.
export function presentConfigFiles(dir: string): string[] {
  const out: string[] = [];
  const isIac = (name: string): boolean =>
    /^Dockerfile(\..+)?$/.test(name) ||
    /^(docker-)?compose.*\.ya?ml$/i.test(name) ||
    /\.ya?ml$/i.test(name);
  const walk = (d: string, rel: string, depth: number) => {
    if (depth > 3 || out.length >= 64) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (out.length >= 64) return;
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (e.name === "node_modules" || e.name === ".git" || e.name === ".next") continue;
        walk(path.join(d, e.name), r, depth + 1);
      } else if (isIac(e.name)) {
        out.push(r);
      }
    }
  };
  walk(dir, "", 0);
  return out;
}

// Is the Trivy binary available? (Installed in the production image; absent in the
// sandbox.)
function trivyAvailable(): Promise<boolean> {
  return new Promise((resolve) => {
    execFile("trivy", ["--version"], { timeout: 8000 }, (err) => resolve(!err));
  });
}

// The child env for the Trivy misconfiguration spawn: the FULL process env (so PATH
// finds trivy and the image's TRIVY_CACHE_DIR is inherited exactly as the working SBOM
// runner uses it), plus a writable, app-owned HOME and TMPDIR. The misconfiguration
// path extracts its embedded CIS checks to a temp/home location on every run; as the
// non-root app user that must be writable (the prod failure was a permission-denied
// write there, while SBOM's vuln/license scan, which only needs TRIVY_CACHE_DIR,
// worked). TRIVY_CACHE_DIR stays whatever the image set (the same writable cache SBOM
// uses), with a writable fallback under the per-run dir. Exported for the env test.
export function trivyMisconfigEnv(dir: string): NodeJS.ProcessEnv {
  return scannerEnv({
    HOME: dir,
    TMPDIR: dir,
    TRIVY_CACHE_DIR: process.env.TRIVY_CACHE_DIR || path.join(dir, "trivy-cache"),
  });
}

// Default Trivy misconfiguration runner. Captures stderr so a real failure is
// surfaced. Never throws.
function defaultTrivy(args: string[]): Promise<ScanRun> {
  return new Promise((resolve) => {
    const { dir, cleanup } = scannerWorkdir("trivy-misconfig-");
    execFile("trivy", args, { timeout: 180_000, maxBuffer: 64 * 1024 * 1024, env: trivyMisconfigEnv(dir), signal: currentCapabilitySignal() }, (_err, stdout, stderr) => {
      cleanup();
      resolve({ stdout: stdout || "", stderr: stderr || "" });
    });
  });
}

// A scanner only counts as having RUN when its output is the shape Trivy produces on
// a successful run (a JSON object with a Results array). A failed run does not, so a
// scan that could not run is never read as clean.
function trivyRan(raw: string): boolean {
  try {
    const d = JSON.parse(raw) as Record<string, unknown>;
    return Boolean(d) && Array.isArray((d as { Results?: unknown }).Results);
  } catch {
    return false;
  }
}

export async function runConfigPosture(
  orgId: string,
  opts: {
    cwd?: string;
    configDir?: string;
    runTrivy?: (args: string[]) => Promise<string | ScanRun>;
    skip?: boolean;
    // When false, run and RETURN findings but do NOT persist (the CI shift-left gate, transient PR-ref scan).
    persist?: boolean;
  } = {}
): Promise<ConfigResult> {
  const cwd = opts.cwd ?? process.cwd();
  const runTrivy = opts.runTrivy ?? defaultTrivy;
  const scanDir = configScanDir(cwd, opts.configDir);

  const findings: ConfigFinding[] = [];
  const suppressed: ConfigFinding[] = [];
  const scanned: string[] = [];
  const notScanned: string[] = [];
  const skipped: string[] = [];
  const scanners: string[] = [];
  let error: string | null = null;

  // Real-runner gate: when the genuine on-disk IaC is scanned (no injected runner), and
  // the scan directory carries NO recognised config files, report an honest
  // "config files not present" unavailable with the real reason, never a clean bill
  // over an empty directory. A test that injects runTrivy controls the result and
  // bypasses this filesystem gate. The present files are surfaced in coverage so the
  // readout names what was scanned.
  const present = opts.runTrivy == null && !opts.skip ? presentConfigFiles(scanDir) : null;
  if (present != null && present.length === 0) {
    error = `no infrastructure-as-code config files present at ${scanDir} (the image COPYs the Dockerfile, any docker-compose/compose file and k8s manifests here; confirm the build copied them and KORRITH_CONFIG_SCAN_DIR points at that path)`;
    notScanned.push(`estate config (${error})`);
    if (opts.persist !== false) await recordConfigFindings(orgId, [], "unavailable", { scanned, notScanned, scanners }, error, []);
    return { findings, status: "unavailable", coverage: { scanned, notScanned, scanners } };
  }

  const trivyOk = !opts.skip && (opts.runTrivy != null || (await trivyAvailable()));
  if (trivyOk) {
    try {
      // Misconfiguration scanning needs NO online vuln database (--skip-db-update) AND
      // no online checks/policy bundle: --skip-check-update makes Trivy use its EMBEDDED
      // CIS-aligned config checks instead of downloading the bundle from ghcr.io. The
      // bundle download was the prod failure (the registry was unreachable, so misconfig
      // produced no result while SBOM's vuln-DB path worked). With both flags the scan
      // is fully offline and lights up independently of any registry.
      //
      // Hardening: --skip-dirs excludes the large, frequently-unreadable build and VCS
      // trees (node_modules, .git, .next) so a single unreadable build artifact under
      // the scan target cannot fail the whole scan. Whatever Trivy still cannot read it
      // logs per file and continues; we surface those skipped paths below as a partial
      // result rather than a total failure.
      const res = asScanRun(await runTrivy(["fs", "--quiet", "--scanners", "misconfig", "--skip-db-update", "--skip-check-update", "--skip-dirs", "node_modules,.git,.next,.semgrep", "--format", "json", scanDir]));
      const denied = deniedPaths(res.stderr);
      if (trivyRan(res.stdout)) {
        // The scan produced a result over the readable targets. If some files were
        // unreadable, this is a PARTIAL result: the misconfig findings stand, but the
        // skipped paths are recorded honestly so no clean bill is implied over them.
        // Partition the parsed findings: a documented, justified suppression (a confirmed false positive)
        // is removed from the ACTIVE set so it never becomes an insight or feeds remediation, but it is
        // tracked and surfaced honestly (never silently gone). Everything else flows normally.
        for (const f of parseTrivyMisconfig(res.stdout)) {
          if (isConfigSuppressed(f.checkId, f.target)) suppressed.push(f);
          else findings.push(f);
        }
        const files = present ?? presentConfigFiles(scanDir);
        const named = files.length ? files.slice(0, 6).join(", ") : "Dockerfile, container and OS config";
        scanned.push(`estate infrastructure-as-code (${named}) via Trivy misconfiguration`);
        scanners.push("trivy-misconfig");
        if (denied.length) {
          skipped.push(...denied);
          notScanned.push(`partial: ${denied.length} unreadable path${denied.length === 1 ? "" : "s"} skipped (${denied.slice(0, 5).join(", ")})`);
        }
      } else {
        // No usable result: surface the REAL error including the exact denied path, not
        // just a distilled "permission denied".
        error = trivyErrorDetail(res.stderr, "Trivy ran but produced no result");
        notScanned.push(`estate config (${error})`);
      }
    } catch (e) {
      error = scannerRunError(e instanceof Error ? e.message : "", "Trivy failed to run");
      notScanned.push(`estate config (${error})`);
    }
  } else {
    error = "Trivy not installed in this environment";
    notScanned.push(`estate config (${error})`);
  }

  // Honest outcome: a clean bill requires Trivy to have actually run. With no scanner,
  // the state is unavailable, never clean. A scan that ran but skipped unreadable
  // paths is a real found/clean over what it scanned, carried with a partial note.
  const status: ConfigStatus = scanners.length === 0 ? "unavailable" : findings.length > 0 ? "found" : "clean";

  if (opts.persist !== false) await recordConfigFindings(orgId, findings, status, { scanned, notScanned, scanners }, error, skipped, suppressed);
  return { findings, status, coverage: { scanned, notScanned, scanners } };
}

// Record the current config-posture findings as estate-only insights and a coverage
// event. Reconciles against the prior open set through the Layer 2 verification loop:
// a finding that still reproduces is kept as the same open row, a finding that no
// longer reproduces on a scan that ACTUALLY RAN is auto-resolved with the verifying
// scan as proof, and a scan that could NOT run never resolves a prior finding (no fake
// clean bill). Estate-only by construction (entityType "platform", entityId orgId).
// Each finding carries its CIS Control mapping; the config CONTENTS are never stored.
export async function recordConfigFindings(
  orgId: string,
  findings: ConfigFinding[],
  status: ConfigStatus,
  coverage: { scanned: string[]; notScanned: string[]; scanners: string[] },
  error: string | null = null,
  skipped: string[] = [],
  suppressed: ConfigFinding[] = []
): Promise<void> {
  const clean = (s: string) => s.replace(/\s*[—–]\s*/g, " - ").replace(/\s{2,}/g, " ").trim();

  // The event is recorded FIRST so its id is the proof stored on any finding the loop
  // verifies as resolved this sweep.
  const ev = await recordEvent({
    orgId,
    source: CONFIG_POSTURE_AGENT,
    type: "config.scanned",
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
      // The check ids that failed (safe metadata, no file contents), for the report.
      checks: [...new Set(findings.map((f) => f.checkId))].slice(0, 24),
      // The real underlying error when the scan could not run.
      error: status === "unavailable" ? error : null,
      // Paths the scan could not read and skipped (a partial result, never a clean
      // bill over them).
      skipped: skipped.slice(0, 16),
      partial: skipped.length > 0,
      // Documented, justified suppressions of confirmed false positives. Surfaced (never silently gone):
      // the count drives the card note, and the per-scan suppressed (checkId, target) pairs are an audit
      // record. These are removed from the active findings BY DESIGN, never hidden.
      suppressionCount: CONFIG_DOCUMENTED_SUPPRESSIONS.length,
      suppressed: suppressed.map((s) => ({ checkId: s.checkId, target: s.target })).slice(0, 16),
    },
  });

  const inputs: CapabilityFindingInput[] = [];

  // Coverage genuinely unavailable: an honest assurance gap carrying the real error,
  // never a clean bill. Resolved automatically on the next successful scan.
  if (status === "unavailable") {
    inputs.push({
      title: "Config-posture coverage unavailable",
      severity: "low",
      recommendation: clean(`CIS configuration checks (Trivy misconfiguration) could not run, so no configuration is asserted clean (no clean bill implied). Underlying error: ${error ?? "the scanner was unavailable"}. Resolve the scanner error on the estate host and re-scan.`),
    });
  }

  // Partial coverage: the scan RAN but some paths were unreadable and skipped. An
  // honest assurance gap that names the skipped paths, so no clean bill is implied
  // over them. The misconfig findings still stand for what was scanned.
  if (status !== "unavailable" && skipped.length) {
    inputs.push({
      title: `Config-posture partial coverage (${skipped.length} path${skipped.length === 1 ? "" : "s"} skipped)`,
      severity: "low",
      recommendation: clean(`The CIS configuration scan ran but could not read ${skipped.length} path${skipped.length === 1 ? "" : "s"}: ${skipped.slice(0, 8).join(", ")}. Those paths were skipped, so no clean bill is implied over them. Grant the scanner read access to them (or confirm they are intentionally excluded) and re-scan. The findings above stand for the configuration that was scanned.`),
    });
  }

  for (const f of findings) {
    const where = f.line != null ? `${f.target}:${f.line}` : f.target;
    inputs.push({
      title: clean(`${f.checkId}: ${f.title} (${where})`).slice(0, 200),
      severity: f.severity,
      recommendation: clean(`Misconfiguration ${f.checkId} (${f.severity}) in ${where}. ${f.resolution} Control mapping: ${f.cisControl}; NIST SP 800-53 CM-6 (configuration settings), ISO 27001 A.8.9. Re-scan after the fix to confirm the insecure default is closed.`),
    });
  }

  await reconcileCapabilityFindings(
    orgId,
    { sourceAgent: CONFIG_POSTURE_AGENT, entityType: "platform", entityId: orgId },
    { scanRan: status !== "unavailable", findings: inputs, scanEventId: ev.id }
  );
}

// The latest recorded config-posture state for this org, or null when none has ever
// run. Drives the honest agent card: a SUCCESSFUL scan (found or clean) reads "live";
// a scan that could not run reads "unavailable", never live and never clean.
export type ConfigStateInfo = { status: ConfigStatus; findingCount: number; checks: string[]; error: string | null; scannedAt: Date; suppressionCount: number };
export async function configPostureState(orgId: string): Promise<ConfigStateInfo | null> {
  const ev = await prisma.event.findFirst({
    where: { orgId, source: CONFIG_POSTURE_AGENT, type: "config.scanned" },
    orderBy: { createdAt: "desc" },
    select: { payload: true, createdAt: true },
  });
  if (!ev) return null;
  const p = (ev.payload ?? {}) as Record<string, unknown>;
  const count = typeof p.findingCount === "number" ? p.findingCount : 0;
  const scanners = Array.isArray(p.scanners) ? p.scanners : [];
  const status: ConfigStatus =
    p.status === "found" || p.status === "clean" || p.status === "unavailable"
      ? p.status
      : scanners.length === 0
        ? "unavailable"
        : count > 0
          ? "found"
          : "clean";
  return {
    status,
    findingCount: count,
    checks: Array.isArray(p.checks) ? (p.checks as unknown[]).map(String) : [],
    error: typeof p.error === "string" ? p.error : null,
    scannedAt: ev.createdAt,
    // The documented-suppression count is a code fact (the registry), so an older event that predates it
    // still reports the true current count, never zero by omission. Mirrors the SAST card.
    suppressionCount: typeof p.suppressionCount === "number" ? p.suppressionCount : CONFIG_DOCUMENTED_SUPPRESSIONS.length,
  };
}

// A successful config-posture scan (found or clean) ran for this org.
export async function configPostureHasRun(orgId: string): Promise<boolean> {
  const s = await configPostureState(orgId);
  return s != null && s.status !== "unavailable";
}
