import { execFile } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { recordEvent } from "@/lib/events";
import { scannerRunError, type ScanRun, asScanRun } from "@/lib/agents/scan-run";
import { currentCapabilitySignal } from "@/lib/sweep-abort";

/*
 * secret-scan: real secret detection (gitleaks) on the Korrith deployment's OWN
 * software, the sibling of vuln-scan and the same estate-own scoping as SCA. It
 * scans the deployed app source and config tree on the box (files only); it never
 * reads the live environment or any platform secrets store. It is explicit about
 * coverage and never conflates a clean run with a scanner that could not run.
 *
 * Findings are recorded as ESTATE-ONLY insights (entityType "platform", entityId
 * orgId), so they surface in the estate Argus, the findings index and the report,
 * and never in any client view. The posture score is unchanged by secret-scan (the
 * Layer 1 score model has no secret-scan input), exactly like SCA.
 *
 * HARD REDACTION (defense in depth): a raw secret is never persisted, logged,
 * rendered or exported. gitleaks runs with --redact, and we mask AGAIN at ingest,
 * before any value reaches the database. A stored finding carries only the rule
 * class, file, line, severity, a control mapping (routed through the shared
 * control-map by finding type) and a minimal MASKED excerpt; never the raw match,
 * never source. A finding that cannot be safely masked is recorded without an
 * excerpt, never with the raw value. The gitleaks "Match"/"Secret" raw fields are
 * read only to derive a mask and are never stored.
 */

export const SECRET_SCAN_AGENT = "secret-scan";

export type SecretFinding = {
  ruleId: string; // the gitleaks rule/class, e.g. aws-access-key (no secret)
  description: string; // the rule's human description (no secret)
  file: string;
  line: number;
  severity: Severity;
  maskedExcerpt: string | null; // masked form only (e.g. AKIA************) or null
  tags: string[];
};

// The honest outcome of a scan, never conflating clean with failed:
//   found       - a scan ran and found exposed secrets
//   clean       - a scan ran successfully and found none (a real all-clear)
//   unavailable - no scanner could run (binary missing, failing, unreachable)
export type SecretScanStatus = "found" | "clean" | "unavailable";

export type SecretScanResult = {
  findings: SecretFinding[];
  status: SecretScanStatus;
  coverage: { scanned: string[]; notScanned: string[]; scanners: string[] };
};

// A redaction sentinel that gitleaks --redact leaves in place of a secret; treated
// as "nothing safe to excerpt".
const REDACTED_RE = /^(REDACTED|\*+)$/i;

// Mask a raw secret to a minimal excerpt that NEVER reproduces the value. A short,
// recognizable prefix is revealed only for long tokens (e.g. AKIA...), followed by
// a fixed run of asterisks that encodes neither the remaining characters nor the
// real length. Short or already-redacted values reveal nothing and return null, so
// the finding falls back to the rule plus file:line form. Exported and pure so the
// redaction guarantee is tested directly.
export function maskSecret(raw: string | null | undefined): string | null {
  if (raw == null) return null;
  const s = String(raw).trim();
  if (!s || REDACTED_RE.test(s)) return null;
  const prefix = s.length >= 12 ? s.slice(0, 4) : "";
  return `${prefix}${"*".repeat(12)}`;
}

// Deterministic severity by rule class (never from the secret value itself):
//   private key                         -> critical
//   cloud provider credential (aws/gcp/azure) -> high
//   low-confidence / high-entropy generic -> medium
//   named api key / token / secret       -> high
//   anything else                        -> medium
export function secretSeverity(ruleId: string, description: string): Severity {
  const r = `${ruleId} ${description}`.toLowerCase();
  if (/private[\s_-]?key|-----begin/.test(r)) return "critical";
  if (/\b(aws|gcp|google[\s_-]?cloud|azure)\b/.test(r)) return "high";
  if (/generic|high[\s_-]?entropy|\bentropy\b/.test(r)) return "medium";
  if (/api[\s_-]?key|token|secret|client[\s_-]?secret|oauth|bearer|credential|password/.test(r)) return "high";
  return "medium";
}

// Parse a gitleaks JSON report (an array of findings) into well-formed, MASKED
// secret findings. The raw "Secret"/"Match" fields are read only to derive a mask
// and are then discarded; they are never carried on the finding. Pure and exported
// so the mapping and the masking are tested against representative output without
// the binary, and so the redaction guarantee can be asserted directly.
export function parseGitleaks(raw: string): SecretFinding[] {
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(data)) return [];
  const out: SecretFinding[] = [];
  const seen = new Set<string>();
  for (const rRaw of data) {
    if (!rRaw || typeof rRaw !== "object") continue;
    const r = rRaw as Record<string, unknown>;
    const ruleId = typeof r.RuleID === "string" && r.RuleID ? r.RuleID : "secret";
    const description = typeof r.Description === "string" ? r.Description : ruleId;
    const file = typeof r.File === "string" && r.File ? r.File : "unknown";
    const line = typeof r.StartLine === "number" ? r.StartLine : 0;
    const tags = Array.isArray(r.Tags) ? r.Tags.filter((t): t is string => typeof t === "string") : [];
    // Read the raw value only to derive a mask; never store it.
    const rawSecret = typeof r.Secret === "string" ? r.Secret : typeof r.Match === "string" ? r.Match : null;
    const maskedExcerpt = maskSecret(rawSecret);
    const key = `${ruleId}:${file}:${line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      ruleId,
      description,
      file,
      line,
      severity: secretSeverity(ruleId, description),
      maskedExcerpt,
      tags,
    });
  }
  return out;
}

// Is the gitleaks binary available? (Installed in the production image; absent in
// the sandbox, where the release binary cannot be fetched.)
function gitleaksAvailable(): Promise<boolean> {
  return new Promise((resolve) => {
    execFile("gitleaks", ["version"], { timeout: 8000 }, (err) => resolve(!err));
  });
}

// Default gitleaks runner. Writes the JSON report to a real temp FILE and reads it
// back, rather than to /dev/stdout: under the app's piped stdout, gitleaks opening
// /dev/stdout fails with "no such device or address" (ENXIO), which was the prod
// "scanner unavailable". Captures stderr so a real failure is surfaced, and exits 0
// even when leaks are found (--exit-code 0). Never throws.
function defaultGitleaks(args: string[]): Promise<ScanRun> {
  return new Promise((resolve) => {
    const dir = mkdtempSync(path.join(tmpdir(), "gitleaks-"));
    const report = path.join(dir, "report.json");
    execFile("gitleaks", [...args, "--report-path", report], { timeout: 180_000, maxBuffer: 64 * 1024 * 1024, signal: currentCapabilitySignal() }, (_err, _stdout, stderr) => {
      let out = "";
      try { out = readFileSync(report, "utf8"); } catch { /* no report written: a real failure, surfaced via stderr */ }
      try { rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ }
      resolve({ stdout: out, stderr: stderr || "" });
    });
  });
}

// The source tree to scan: SECRET_SCAN_SOURCE_DIR, else the app's src/ when present,
// else the app root. In the standalone runtime the real source is at <cwd>/src (it is
// copied into the image), so we scan that rather than the whole /app (which would also
// scan the large compiled bundle, risking false positives and a slow or oversized run).
function secretSourceDir(cwd: string): string {
  if (process.env.SECRET_SCAN_SOURCE_DIR) return process.env.SECRET_SCAN_SOURCE_DIR;
  const src = path.join(cwd, "src");
  return existsSync(src) ? src : cwd;
}

// A scanner only counts as having RUN when its output is the shape it produces on
// a successful run: gitleaks writes a JSON array (empty on a clean run). A failed
// run (binary missing, an error) does not, so we never read failure as clean.
function gitleaksRan(raw: string): boolean {
  try {
    return Array.isArray(JSON.parse(raw));
  } catch {
    return false;
  }
}

export async function runSecretScan(
  orgId: string,
  opts: {
    cwd?: string;
    runGitleaks?: (args: string[]) => Promise<string | ScanRun>;
    skip?: boolean;
    // When false, run and RETURN findings but do NOT persist (the CI shift-left gate, transient PR-ref scan).
    persist?: boolean;
  } = {}
): Promise<SecretScanResult> {
  const cwd = opts.cwd ?? process.cwd();
  const runGitleaks = opts.runGitleaks ?? defaultGitleaks;

  const findings: SecretFinding[] = [];
  const scanned: string[] = [];
  const notScanned: string[] = [];
  const scanners: string[] = [];
  let error: string | null = null;

  // gitleaks on the estate's own source tree. gitleaks v8 replaced the legacy
  // "detect --no-git --source <dir>" with "dir <path>", so we use the v8 form pointed
  // at the real source tree in the image (<cwd>/src). It only counts as having run
  // when it returns a real JSON report; a binary that is present but errors produces no
  // result and is recorded as not-scanned with the real error, never as clean.
  // --redact redacts at the source; we mask again. --exit-code 0 keeps a leak from
  // looking like a failure.
  const src = secretSourceDir(cwd);
  const gitleaksOk = !opts.skip && (opts.runGitleaks != null || (await gitleaksAvailable()));
  if (gitleaksOk) {
    try {
      const res = asScanRun(await runGitleaks([
        "dir",
        src,
        "--report-format",
        "json",
        "--redact",
        "--no-banner",
        "--exit-code",
        "0",
      ]));
      if (gitleaksRan(res.stdout)) {
        findings.push(...parseGitleaks(res.stdout));
        scanned.push("app source tree on disk (gitleaks dir)");
        scanners.push("gitleaks");
      } else {
        error = scannerRunError(res.stderr, "gitleaks ran but produced no report");
        notScanned.push(`app source tree (${error})`);
      }
    } catch (e) {
      error = scannerRunError(e instanceof Error ? e.message : "", "gitleaks failed to run");
      notScanned.push(`app source tree (${error})`);
    }
  } else {
    error = "gitleaks not installed in this environment";
    notScanned.push(`app source tree (${error})`);
  }

  // Honest outcome: a clean bill requires at least one scanner to have actually
  // run. With no scanner, the state is unavailable, never clean.
  const status: SecretScanStatus = scanners.length === 0 ? "unavailable" : findings.length > 0 ? "found" : "clean";

  if (opts.persist !== false) await recordSecretScanFindings(orgId, findings, status, { scanned, notScanned, scanners }, error);
  return { findings, status, coverage: { scanned, notScanned, scanners } };
}

// Record the current secret findings as estate-only insights and a coverage event.
// Supersedes the prior secret-scan set first so a re-scan reflects current state
// rather than piling up. Estate-only by construction: entityType "platform",
// entityId orgId, so insightsForClient never returns them. The stored insight
// carries only the rule class, file, line, severity and a MASKED excerpt; the
// control mapping is routed through the shared control-map (finding type "secret")
// at render time, not hardcoded here.
export async function recordSecretScanFindings(
  orgId: string,
  findings: SecretFinding[],
  status: SecretScanStatus,
  coverage: { scanned: string[]; notScanned: string[]; scanners: string[] },
  error: string | null = null
): Promise<void> {
  // Rule descriptions come from an external ruleset and may contain an em or en
  // dash; normalise to a plain hyphen so no generated deliverable ever carries one.
  const clean = (s: string) => s.replace(/\s*[—–]\s*/g, " - ").replace(/\s{2,}/g, " ").trim();

  // The event is recorded FIRST so its id is the proof stored on any finding the Layer
  // 2 verification loop resolves this sweep.
  const ev = await recordEvent({
    orgId,
    source: SECRET_SCAN_AGENT,
    type: "secret.scanned",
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
      // The real underlying error when the scan could not run.
      error: status === "unavailable" ? error : null,
    },
  });

  const inputs: CapabilityFindingInput[] = [];

  // Coverage genuinely unavailable: an honest assurance gap carrying the real error,
  // never a clean bill. Resolved automatically on the next successful scan.
  if (status === "unavailable") {
    inputs.push({
      title: "Secret-scan coverage unavailable",
      severity: "low",
      recommendation: clean(`Secret detection (gitleaks) could not run, so no secrets are asserted clean (no clean bill implied). Underlying error: ${error ?? "the scanner was unavailable"}. Resolve the scanner error on the estate host and re-scan.`),
    });
  }

  for (const f of findings) {
    const excerpt = f.maskedExcerpt ? ` Masked match: ${f.maskedExcerpt}.` : "";
    inputs.push({
      title: clean(`${f.ruleId}: ${f.file}:${f.line}`).slice(0, 200),
      severity: f.severity,
      recommendation: clean(`Exposed secret detected by gitleaks (${f.description}) at ${f.file}:${f.line} (${f.severity}).${excerpt} Rotate the credential immediately, remove it from source, and move it to a secrets manager or environment configuration, then re-scan.`),
    });
  }

  await reconcileCapabilityFindings(
    orgId,
    { sourceAgent: SECRET_SCAN_AGENT, entityType: "platform", entityId: orgId },
    { scanRan: status !== "unavailable", findings: inputs, scanEventId: ev.id }
  );
}

// The latest recorded secret-scan state for this org, or null when none has ever
// run. Drives the honest agent card: a SUCCESSFUL scan (found or clean) reads
// "live"; a scan that could not run reads "unavailable", never live and never clean.
export type SecretScanStateInfo = { status: SecretScanStatus; findingCount: number; error: string | null; scannedAt: Date };
export async function secretScanState(orgId: string): Promise<SecretScanStateInfo | null> {
  const ev = await prisma.event.findFirst({
    where: { orgId, source: SECRET_SCAN_AGENT, type: "secret.scanned" },
    orderBy: { createdAt: "desc" },
    select: { payload: true, createdAt: true },
  });
  if (!ev) return null;
  const p = (ev.payload ?? {}) as Record<string, unknown>;
  const count = typeof p.findingCount === "number" ? p.findingCount : 0;
  const scanners = Array.isArray(p.scanners) ? p.scanners : [];
  // Honest status, with a safe derivation for any event recorded before status was
  // stored: no scanner means unavailable; otherwise found/clean by count.
  const status: SecretScanStatus =
    p.status === "found" || p.status === "clean" || p.status === "unavailable"
      ? p.status
      : scanners.length === 0
        ? "unavailable"
        : count > 0
          ? "found"
          : "clean";
  return { status, findingCount: count, error: typeof p.error === "string" ? p.error : null, scannedAt: ev.createdAt };
}

// A successful scan (found or clean) ran for this org. Drives "live where it
// actually ran": false when no scan ran or the scan could not complete.
export async function secretScanHasRun(orgId: string): Promise<boolean> {
  const s = await secretScanState(orgId);
  return s != null && s.status !== "unavailable";
}
