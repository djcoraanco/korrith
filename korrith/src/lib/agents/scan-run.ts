/*
 * Shared helpers for the Layer 2 scanner runners (sast, secret-scan, config-posture,
 * sbom). A scan invocation returns BOTH stdout and stderr so that when a scan does not
 * produce a usable result the runner can surface the REAL underlying error (e.g. a
 * permission denied, a missing checks bundle, an unreachable registry) in the
 * capability state and any coverage finding, rather than a generic "scanner
 * unavailable". Test injections may return just stdout (a string); asScanRun adapts.
 */

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

export type ScanRun = { stdout: string; stderr: string };

// Adapt an injected runner (which may return only stdout as a string) to the full
// stdout+stderr shape the runners read.
export function asScanRun(r: string | ScanRun): ScanRun {
  return typeof r === "string" ? { stdout: r, stderr: "" } : r;
}

// Distil a scanner's stderr (or an exception message) into a single, content-free,
// dash-free line for the capability state and coverage finding. ANSI colour codes are
// stripped, em and en dashes normalised to a plain hyphen, whitespace collapsed, and
// the length capped. Falls back to a provided generic message when there is no real
// error text.
export function scannerRunError(stderr: string, fallback: string): string {
  const cleaned = (stderr || "")
    .replace(/\[[0-9;]*m/g, "") // ANSI colour codes
    .replace(/\s*[—–]\s*/g, " - ")
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) return fallback.slice(0, 300);
  // Prefer the most specific trailing sentence/line over a generic preamble.
  const parts = cleaned.split(/(?<=[.:])\s+/).filter(Boolean);
  const pick = parts.length ? parts[parts.length - 1] : cleaned;
  return (pick || fallback).slice(0, 300);
}

// Build the environment for a scanner child process. CRITICAL: it always EXTENDS the
// full process environment (so PATH, and any inherited scanner config the image set
// such as TRIVY_CACHE_DIR, are preserved), then layers the overrides on top. A scanner
// must NEVER be handed a bare custom env that lacks PATH: the prod regression was a
// non-root spawn losing PATH (the binary read as "not installed") and HOME pointing at
// an unwritable path (a permission-denied write). Pure.
export function scannerEnv(overrides: Record<string, string>): NodeJS.ProcessEnv {
  return { ...process.env, ...overrides };
}

// A fresh per-run directory the app user owns and can write, for a scanner's HOME,
// cache, temp or settings. Some scanners (semgrep, and Trivy's misconfiguration checks
// path) write state to HOME or a temp dir on EVERY run; as the non-root app user those
// must resolve to a writable path, never the system root. Returns the dir and a
// cleanup function to drop it after the run.
export function scannerWorkdir(prefix: string): { dir: string; cleanup: () => void } {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  return { dir, cleanup: () => { try { rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ } } };
}
