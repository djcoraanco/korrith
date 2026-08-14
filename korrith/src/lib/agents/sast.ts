import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";

import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { recordEvent } from "@/lib/events";
import { scannerRunError, scannerEnv, scannerWorkdir, type ScanRun, asScanRun } from "@/lib/agents/scan-run";
import { currentCapabilitySignal } from "@/lib/sweep-abort";

/*
 * sast: static application security testing of the estate's OWN source code, the
 * next Layer 2 capability and a sibling of vuln-scan / secret-scan / sbom (estate-own
 * software, estate-only by construction). Where SBOM and vuln-scan look at COMPONENTS,
 * SAST looks at the CODE itself for security bugs (injection sinks, command execution,
 * disabled certificate validation, weak crypto, unsafe HTML).
 *
 * It runs Semgrep against a VENDORED, offline security ruleset (scripts/semgrep-rules),
 * so the scan is deterministic and makes no external registry call at scan time. The
 * production image installs Semgrep; the sandbox cannot, so it records the honest
 * "unavailable" state and never a fake clean bill.
 *
 * Redaction (mirroring secret-scan): a SAST finding points at code, so the matched
 * SOURCE LINE is never stored, rendered or exported. Only the rule id, the file:line
 * location and the rule's own safe description are reported. The reported severity is
 * aligned to Korrith's curated scale (critical/high/medium/low/info); the raw Semgrep
 * severity never drifts it. Findings are estate-only (entityType "platform", entityId
 * orgId), so a client never sees them; the posture score is unchanged (no Layer 1
 * graded-check key), so findings are surfaced without moving the score.
 */

export const SAST_AGENT = "sast";

// A DOCUMENTED, JUSTIFIED suppression of a known-INTENTIONAL pattern. Each entry mirrors a narrow, rule-
// scoped inline `nosemgrep` annotation at the exact source call site (the annotation IS the audit record;
// this registry surfaces it so the capability shows the suppression honestly, never silently gone and
// never a fabricated clean). HONESTY: a justified suppression of a real-but-intentional pattern is not
// hiding a real risk; it removes a finding that is known-safe BY DESIGN. The suppression is NARROW: it is
// rule-scoped and per-call-site, so the rule still fires on any new, unjustified occurrence elsewhere.
export type SastSuppression = { rule: string; file: string; reason: string };

// The tls-reject suppressions: three agents (credential-validation, site-posture, cert-watch) MUST be
// able to connect to client sites whose certificates are broken or expired in order to ASSESS them, so
// rejectUnauthorized is disabled for those specific outbound assessment connections only. These are not
// real vulnerabilities; without this documentation they headline the exposure graph as exploitable-entry
// paths. credential-validation carries two such call sites (the credential attempt and the access check).
export const TLS_REJECT_SUPPRESSIONS: SastSuppression[] = [
  { rule: "korrith-tls-reject-unauthorized-disabled", file: "src/lib/agents/credential-validation.ts", reason: "validates credentials against client sites that legitimately present broken or expired certificates; assessing such sites is the purpose, so rejectUnauthorized is off for the gated, owned-staging-first outbound assessment connection only" },
  { rule: "korrith-tls-reject-unauthorized-disabled", file: "src/lib/agents/credential-validation.ts", reason: "unauthenticated access check against client sites that may have invalid certificates; rejectUnauthorized is off for the gated outbound assessment connection only" },
  { rule: "korrith-tls-reject-unauthorized-disabled", file: "src/lib/agents/site-posture.ts", reason: "must complete the TLS handshake even on an untrusted or expired chain to read the protocol and certificate and report the real trust result; rejectUnauthorized is off for the outbound assessment connection only" },
  { rule: "korrith-tls-reject-unauthorized-disabled", file: "src/lib/agents/cert-watch.ts", reason: "reads the leaf certificate's expiry from a live handshake, including on already-untrusted or expired chains it exists to warn about; rejectUnauthorized is off for the outbound assessment connection only" },
];

// Documented false-positive suppressions: a rule matched a construct that is NOT the sink it targets, so
// the suppression would be a documented honesty record (not hiding a real risk), kept visible like any
// other. Currently EMPTY by design: the only entry here was the vulncheck.ts RegExp.prototype.exec
// match against korrith-child-process-shell-exec; that was root-caused away by tightening the rule to be
// import-aware (it now fires only on a genuine child_process shell-execution API), so the suppression is
// obsolete and removed. A suppression for a finding that no longer fires is dead noise, not honesty.
export const FALSE_POSITIVE_SUPPRESSIONS: SastSuppression[] = [];

// Every documented suppression in the estate. The audit record the SAST capability surfaces.
export const DOCUMENTED_SUPPRESSIONS: SastSuppression[] = [...TLS_REJECT_SUPPRESSIONS, ...FALSE_POSITIVE_SUPPRESSIONS];

export type SastFinding = {
  ruleId: string; // the vendored rule id (e.g. korrith-eval-use)
  file: string; // repo-relative path
  line: number;
  severity: Severity; // aligned to the curated scale
  message: string; // the rule's safe description, never source code
  cwe: string | null;
  owasp: string | null;
};

// The honest outcome of a scan, never conflating clean with failed:
//   found       - a scan ran and found code findings
//   clean       - a scan ran successfully and found none (a real all-clear)
//   unavailable - Semgrep could not run (binary missing, ruleset missing, error)
export type SastStatus = "found" | "clean" | "unavailable";

export type SastResult = {
  findings: SastFinding[];
  status: SastStatus;
  coverage: { scanned: string[]; notScanned: string[]; scanners: string[] };
};

// Align a raw Semgrep severity (ERROR/WARNING/INFO) to the curated Korrith scale.
// We never auto-assign "critical" from a scanner; the highest a SAST rule reaches
// here is "high" (ERROR), so the raw scanner severity cannot drift the scale up.
export function sastSeverity(raw: string): Severity {
  switch ((raw || "").toUpperCase()) {
    case "ERROR": return "high";
    case "WARNING": return "medium";
    case "INFO": return "low";
    default: return "low";
  }
}

// Parse `semgrep --json` output into well-formed, REDACTED findings. Pure and
// exported so the mapping is tested against real Semgrep output without the binary.
// The matched source line (result.extra.lines) is deliberately NEVER read.
export function parseSemgrep(raw: string): SastFinding[] {
  let data: { results?: Array<Record<string, unknown>> };
  try {
    data = JSON.parse(raw);
  } catch {
    return [];
  }
  const out: SastFinding[] = [];
  const seen = new Set<string>();
  for (const rRaw of data.results ?? []) {
    const r = rRaw as Record<string, unknown>;
    const ruleIdFull = typeof r.check_id === "string" ? r.check_id : null;
    const file = typeof r.path === "string" ? r.path : null;
    if (!ruleIdFull || !file) continue;
    // Semgrep prefixes the rule id with the config path; keep only the rule's own id.
    const ruleId = ruleIdFull.split(".").pop() || ruleIdFull;
    const start = r.start && typeof r.start === "object" ? (r.start as Record<string, unknown>) : null;
    const line = start && typeof start.line === "number" ? start.line : 0;
    const extra = r.extra && typeof r.extra === "object" ? (r.extra as Record<string, unknown>) : {};
    const meta = extra.metadata && typeof extra.metadata === "object" ? (extra.metadata as Record<string, unknown>) : {};
    const key = `${ruleId}:${file}:${line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    // The repo-relative path; strip any absolute prefix so nothing about the host
    // filesystem layout leaks into a finding.
    const rel = file.replace(/^.*?\/(src\/|scripts\/)/, "$1");
    out.push({
      ruleId,
      file: rel,
      line,
      severity: sastSeverity(typeof extra.severity === "string" ? extra.severity : "INFO"),
      // The rule MESSAGE (authored by us), never the matched source line.
      message: typeof extra.message === "string" ? extra.message.replace(/\s+/g, " ").trim() : `Security finding from ${ruleId}`,
      cwe: typeof meta.cwe === "string" ? meta.cwe : Array.isArray(meta.cwe) && typeof meta.cwe[0] === "string" ? (meta.cwe[0] as string) : null,
      owasp: typeof meta.owasp === "string" ? meta.owasp : Array.isArray(meta.owasp) && typeof meta.owasp[0] === "string" ? (meta.owasp[0] as string) : null,
    });
  }
  return out;
}

// The child env for a Semgrep spawn: always the FULL process env (so PATH finds
// /opt/semgrep/bin/semgrep) extended with a writable, app-owned HOME and Semgrep state
// paths under the given dir. Semgrep writes a settings file and version cache on EVERY
// run (even `--version`), so as the non-root app user HOME and those paths must be
// writable: the prod failure was the availability check running `semgrep --version`
// with the default env and HOME unwritable, which raised
// "Permission denied: '/.semgrep'" and made the runner report "Semgrep not installed".
// Exported for the env test.
export function semgrepEnv(dir: string): NodeJS.ProcessEnv {
  return scannerEnv({
    HOME: dir,
    TMPDIR: dir,
    SEMGREP_SETTINGS_FILE: path.join(dir, "settings.yml"),
    SEMGREP_VERSION_CACHE_PATH: path.join(dir, "version"),
    SEMGREP_SEND_METRICS: "off",
  });
}

// Is the Semgrep binary available and runnable? Runs `semgrep --version` with the SAME
// writable env the scan uses (so the version check cannot fail on an unwritable HOME);
// a non-zero exit means genuinely absent or unrunnable, never a permission artifact.
function semgrepAvailable(): Promise<boolean> {
  return new Promise((resolve) => {
    const { dir, cleanup } = scannerWorkdir("semgrep-");
    execFile("semgrep", ["--version", "--disable-version-check"], { timeout: 15000, env: semgrepEnv(dir) }, (err) => {
      cleanup();
      resolve(!err);
    });
  });
}

// The vendored offline ruleset directory and the source tree to scan. The ruleset
// ships in scripts/ (copied into the runtime image); the source is scanned from
// SAST_SOURCE_DIR, else the app's src/ when present, else the app root.
function rulesetDir(cwd: string): string {
  return path.join(cwd, "scripts", "semgrep-rules");
}
function sourceDir(cwd: string): string {
  if (process.env.SAST_SOURCE_DIR) return process.env.SAST_SOURCE_DIR;
  const src = path.join(cwd, "src");
  return existsSync(src) ? src : cwd;
}

// Default Semgrep runner: the vendored config, JSON output, fully offline (metrics
// off, no version check, no registry). Runs with the SAME writable, PATH-preserving env
// as the availability check (semgrepEnv), and captures stderr so a real failure is
// surfaced. Never throws.
function defaultSemgrep(args: string[]): Promise<ScanRun> {
  return new Promise((resolve) => {
    const { dir, cleanup } = scannerWorkdir("semgrep-");
    execFile("semgrep", args, { timeout: 240_000, maxBuffer: 64 * 1024 * 1024, env: semgrepEnv(dir), signal: currentCapabilitySignal() }, (_err, stdout, stderr) => {
      cleanup();
      resolve({ stdout: stdout || "", stderr: stderr || "" });
    });
  });
}

// A scanner only counts as having RUN when its output is the shape Semgrep produces
// on a successful run (a JSON object with a results array). A failed run (binary
// missing, ruleset error) does not, so we never read failure as clean.
function semgrepRan(raw: string): boolean {
  try {
    const d = JSON.parse(raw) as Record<string, unknown>;
    return Boolean(d) && Array.isArray((d as { results?: unknown }).results);
  } catch {
    return false;
  }
}

export async function runSast(
  orgId: string,
  opts: {
    cwd?: string;
    runSemgrep?: (args: string[]) => Promise<string | ScanRun>;
    skip?: boolean;
    // When false, run the scan and RETURN the findings but do NOT persist them (no event, no insight). The
    // CI shift-left gate uses this so a transient PR-ref scan never pollutes the estate's standing posture.
    persist?: boolean;
  } = {}
): Promise<SastResult> {
  const cwd = opts.cwd ?? process.cwd();
  const runSemgrep = opts.runSemgrep ?? defaultSemgrep;

  const findings: SastFinding[] = [];
  const scanned: string[] = [];
  const notScanned: string[] = [];
  const scanners: string[] = [];
  // The real underlying error when the scan could not run, surfaced in the state and
  // the coverage finding so a failure is never just "scanner unavailable".
  let error: string | null = null;

  const rules = rulesetDir(cwd);
  const src = sourceDir(cwd);
  // The vendored ruleset must be present for an offline, deterministic scan. When it
  // is missing we never silently fall back to the network registry.
  const rulesetPresent = opts.runSemgrep != null || existsSync(rules);
  const semgrepOk = !opts.skip && rulesetPresent && (opts.runSemgrep != null || (await semgrepAvailable()));
  if (semgrepOk) {
    try {
      const res = asScanRun(await runSemgrep([
        "--config",
        rules,
        "--json",
        "--metrics",
        "off",
        "--disable-version-check",
        "--quiet",
        "--no-git-ignore",
        src,
      ]));
      if (semgrepRan(res.stdout)) {
        findings.push(...parseSemgrep(res.stdout));
        scanned.push("app source tree (Semgrep, vendored offline ruleset)");
        scanners.push("semgrep");
      } else {
        error = scannerRunError(res.stderr, "Semgrep ran but produced no result (e.g. a ruleset error)");
        notScanned.push(`app source tree (${error})`);
      }
    } catch (e) {
      error = scannerRunError(e instanceof Error ? e.message : "", "Semgrep failed to run");
      notScanned.push(`app source tree (${error})`);
    }
  } else if (!rulesetPresent) {
    error = "vendored Semgrep ruleset not present in this environment";
    notScanned.push(`app source tree (${error})`);
  } else {
    error = "Semgrep not installed in this environment";
    notScanned.push(`app source tree (${error})`);
  }

  // Honest outcome: a clean bill requires Semgrep to have actually run. With no
  // scanner, the state is unavailable, never clean.
  const status: SastStatus = scanners.length === 0 ? "unavailable" : findings.length > 0 ? "found" : "clean";

  if (opts.persist !== false) await recordSastFindings(orgId, findings, status, { scanned, notScanned, scanners }, error);
  return { findings, status, coverage: { scanned, notScanned, scanners } };
}

// Record the current SAST findings as estate-only insights and a coverage event.
// Supersedes the prior SAST set first so a re-scan reflects the current state rather
// than piling up. Estate-only by construction: entityType "platform", entityId orgId,
// so insightsForClient never returns them. Redacted: rule id + file:line + the safe
// rule message only, never the matched source line. When the scan could not run, the
// REAL underlying error is stored in the event and raised as a coverage finding.
export async function recordSastFindings(
  orgId: string,
  findings: SastFinding[],
  status: SastStatus,
  coverage: { scanned: string[]; notScanned: string[]; scanners: string[] },
  error: string | null = null
): Promise<void> {
  const clean = (s: string) => s.replace(/\s*[—–]\s*/g, " - ").replace(/\s{2,}/g, " ").trim();

  // The event is recorded FIRST so its id is the proof stored on any finding the Layer
  // 2 verification loop resolves this sweep.
  const ev = await recordEvent({
    orgId,
    source: SAST_AGENT,
    type: "code.scanned",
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
      // The rule ids that fired (safe metadata, no source), for the readout/report.
      rules: [...new Set(findings.map((f) => f.ruleId))].slice(0, 24),
      // The count of documented, justified suppressions of known-intentional patterns. Surfaced so the
      // capability shows them honestly (suppressed-with-justification, never silently gone).
      suppressionCount: DOCUMENTED_SUPPRESSIONS.length,
      // The real underlying error when the scan could not run, so the card/state are
      // never just "scanner unavailable".
      error: status === "unavailable" ? error : null,
    },
  });

  const inputs: CapabilityFindingInput[] = [];

  // Coverage genuinely unavailable: an honest assurance gap carrying the real error,
  // never a clean bill. Resolved automatically on the next successful scan.
  if (status === "unavailable") {
    inputs.push({
      title: "SAST coverage unavailable",
      severity: "low",
      recommendation: clean(`Static analysis (Semgrep) could not run, so no code findings are asserted (no clean bill implied). Underlying error: ${error ?? "the scanner or its vendored ruleset was unavailable"}. Resolve the scanner error on the estate host and re-scan.`),
    });
  }

  for (const f of findings) {
    const refs = [f.cwe, f.owasp].filter(Boolean).join("; ");
    inputs.push({
      title: clean(`${f.ruleId}: ${f.file}:${f.line}`).slice(0, 200),
      severity: f.severity,
      recommendation: clean(`Static analysis flagged ${f.file}:${f.line} (${f.ruleId}, ${f.severity}). ${f.message} Review the code path and remediate, then re-scan.${refs ? ` Control mapping: ${refs}; NIST SP 800-53 SA-11 (developer security testing), SOC 2 CC8.1.` : " Control mapping: NIST SP 800-53 SA-11 (developer security testing), SOC 2 CC8.1."}`),
    });
  }

  await reconcileCapabilityFindings(
    orgId,
    { sourceAgent: SAST_AGENT, entityType: "platform", entityId: orgId },
    { scanRan: status !== "unavailable", findings: inputs, scanEventId: ev.id }
  );
}

// The latest recorded SAST state for this org, or null when none has ever run.
// Drives the honest agent card: a SUCCESSFUL scan (found or clean) reads "live"; a
// scan that could not run reads "unavailable", never live and never clean.
export type SastStateInfo = { status: SastStatus; findingCount: number; rules: string[]; error: string | null; scannedAt: Date; suppressionCount: number };
export async function sastState(orgId: string): Promise<SastStateInfo | null> {
  const ev = await prisma.event.findFirst({
    where: { orgId, source: SAST_AGENT, type: "code.scanned" },
    orderBy: { createdAt: "desc" },
    select: { payload: true, createdAt: true },
  });
  if (!ev) return null;
  const p = (ev.payload ?? {}) as Record<string, unknown>;
  const count = typeof p.findingCount === "number" ? p.findingCount : 0;
  const scanners = Array.isArray(p.scanners) ? p.scanners : [];
  const status: SastStatus =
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
    rules: Array.isArray(p.rules) ? (p.rules as unknown[]).map(String) : [],
    error: typeof p.error === "string" ? p.error : null,
    scannedAt: ev.createdAt,
    // The documented-suppression count is a code fact (the registry), so an older event that predates it
    // still reports the true current count, never zero by omission.
    suppressionCount: typeof p.suppressionCount === "number" ? p.suppressionCount : DOCUMENTED_SUPPRESSIONS.length,
  };
}

// A successful SAST scan (found or clean) ran for this org. Drives "live where it
// actually ran": false when no scan ran or the scan could not complete.
export async function sastHasRun(orgId: string): Promise<boolean> {
  const s = await sastState(orgId);
  return s != null && s.status !== "unavailable";
}
