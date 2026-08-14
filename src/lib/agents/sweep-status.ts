/*
 * Live sweep action checklist. In-process state (single app container) tracking
 * the real checks a sweep runs and their status as each completes, so the UI can
 * show what actually ran rather than a canned animation. A check that could not
 * run is marked failed/skipped with its reason, never a fake "done". The
 * setters are no-ops outside a sweep (the list is empty), so the scheduled
 * site-posture agent does not touch this state.
 */

export type CheckStatus = "pending" | "running" | "done" | "failed" | "skipped";
export type SweepCheck = { key: string; label: string; status: CheckStatus; reason?: string };

// The ordered list of checks a full sweep performs.
const CHECK_LIST: { key: string; label: string }[] = [
  { key: "headers", label: "web security headers" },
  { key: "tls", label: "TLS / certificate" },
  { key: "spf", label: "SPF" },
  { key: "dkim", label: "DKIM" },
  { key: "dmarc", label: "DMARC" },
  { key: "dnssec", label: "DNSSEC" },
  { key: "caa", label: "CAA" },
  { key: "cname", label: "dangling CNAME / takeover" },
  { key: "subdomains", label: "subdomain enumeration (CT logs)" },
  { key: "ports", label: "port / exposure check" },
  { key: "host", label: "host linkage" },
  { key: "coherence", label: "coherence reconcile" },
];

let checks: SweepCheck[] = [];

export function resetSweepChecks(): void {
  checks = CHECK_LIST.map((c) => ({ ...c, status: "pending" }));
}

export function setSweepCheck(key: string, status: CheckStatus, reason?: string): void {
  const c = checks.find((x) => x.key === key);
  if (!c) return;
  c.status = status;
  if (reason !== undefined) c.reason = reason;
}

export function getSweepChecks(): SweepCheck[] {
  return checks;
}

export function clearSweepChecks(): void {
  checks = [];
}
