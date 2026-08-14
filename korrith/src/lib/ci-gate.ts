import type { Severity } from "@prisma/client";

import { runSast } from "@/lib/agents/sast";
import { runVulnScan } from "@/lib/agents/vuln-scan";
import { runSecretScan } from "@/lib/agents/secret-scan";
import { runConfigPosture } from "@/lib/agents/config-posture";
import type { ScanRun } from "@/lib/agents/scan-run";

/*
 * CI/CD shift-left code-security gate. A customer's pipeline calls the authenticated endpoint on a pull
 * request or release; this runs the REAL code-security scan set (SAST, SCA, secrets, IaC config) against the
 * target ref's code and returns the findings plus a transparent pass/fail gate.
 *
 * Honest states (load-bearing): the scanners' real results drive the gate. A scanner that cannot run reads
 * honest-unavailable WITH the reason, and the gate is then NOT a clean pass: a clean PASS means every scanner
 * actually ran and nothing tripped the threshold, never that a scanner failed to run. The verdict names
 * exactly which findings tripped it.
 *
 * The gate threshold is operator-set and transparent (KORRITH_CI_GATE_SEVERITY, default "high"); an optional
 * KORRITH_CI_GATE_EXPLOITABLE_ONLY restricts the SCA (dependency CVE) gate to exploitable (CISA-KEV-listed)
 * findings to cut CVE noise, while SAST / secret / IaC findings always trip on severity.
 *
 * SCORE-DISCIPLINE: this is a code-security gate, separate from the locked Layer-1 posture score. The
 * assessment runs the scanners with persist=false, so a transient PR-ref scan writes nothing and moves no
 * score (code-security findings do not move the Layer-1 score even when persisted). White-label throughout.
 */

const SEV_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const RANK_SEV: Severity[] = ["info", "low", "medium", "high", "critical"];

// The operator-configured threshold severity: a finding at or above this trips the gate. Default "high".
export function ciGateThreshold(env: NodeJS.ProcessEnv = process.env): Severity {
  const raw = (env.KORRITH_CI_GATE_SEVERITY ?? "").trim().toLowerCase();
  return (RANK_SEV as string[]).includes(raw) ? (raw as Severity) : "high";
}

// When set, a dependency-CVE (SCA) finding trips ONLY if it is exploitable (on the CISA KEV catalog), so the
// SCA gate is not tripped by every theoretical CVE. SAST / secret / IaC findings always trip on severity.
export function ciGateExploitableOnly(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = (env.KORRITH_CI_GATE_EXPLOITABLE_ONLY ?? "").trim().toLowerCase();
  return raw === "1" || raw === "true";
}

export type CiScanner = "sast" | "sca" | "secret-scan" | "config-posture";
export type CiVerdict = "pass" | "fail" | "unavailable";

// A normalized code-security finding for the gate. `exploitable` is the CISA-KEV signal for an SCA finding
// (true / false); null for the other scanners, which carry no exploitability signal.
export type CiFinding = {
  scanner: CiScanner;
  id: string;
  title: string;
  severity: Severity;
  location: string;
  exploitable: boolean | null;
};

export type CiScannerState = { scanner: CiScanner; status: "found" | "clean" | "unavailable"; findingCount: number; reason: string | null };

export type CiAssessment = {
  ref: string;
  verdict: CiVerdict;
  gate: { threshold: Severity; exploitableOnly: boolean };
  // The findings that tripped the gate, named exactly. Empty on a pass or an honest-unavailable.
  tripped: CiFinding[];
  // Every code-security finding the scanners returned (transparent, regardless of the threshold).
  findings: CiFinding[];
  // The honest per-scanner state; a scanner that could not run reads unavailable with the reason.
  scanners: CiScannerState[];
};

// Does this finding trip the gate? At or above the threshold severity; an SCA finding under exploitable-only
// mode trips only when it is KEV-listed (exploitable).
function tripsGate(f: CiFinding, threshold: Severity, exploitableOnly: boolean): boolean {
  if (SEV_RANK[f.severity] < SEV_RANK[threshold]) return false;
  if (exploitableOnly && f.scanner === "sca" && f.exploitable !== true) return false;
  return true;
}

// Compute the honest gate verdict. fail when any finding trips; otherwise unavailable when any scanner could
// not run (a clean pass is never claimed off a scanner that did not run); otherwise pass. Pure.
export function computeCiGate(
  findings: CiFinding[],
  scanners: CiScannerState[],
  threshold: Severity,
  exploitableOnly: boolean
): { verdict: CiVerdict; tripped: CiFinding[] } {
  const tripped = findings.filter((f) => tripsGate(f, threshold, exploitableOnly));
  if (tripped.length > 0) return { verdict: "fail", tripped };
  if (scanners.some((s) => s.status === "unavailable")) return { verdict: "unavailable", tripped: [] };
  return { verdict: "pass", tripped: [] };
}

export type CiAssessmentDeps = {
  cwd?: string;
  ref?: string;
  // The CI gate never persists a transient PR-ref scan into the estate posture (default false). Override to
  // true only for a deliberate self-assessment of the deployed code.
  persist?: boolean;
  threshold?: Severity;
  exploitableOnly?: boolean;
  // Injectable scanner runners so a test drives fixtures, never the live scanners or network.
  sast?: { runSemgrep?: (args: string[]) => Promise<string | ScanRun>; skip?: boolean };
  vuln?: { runNpmAudit?: (cwd: string) => Promise<string>; runTrivy?: (args: string[]) => Promise<string>; skipTrivy?: boolean; fetchKev?: () => Promise<{ raw: string | null; reason: string | null }>; fetchEpss?: (cveIds: string[]) => Promise<{ raw: string | null; reason: string | null }> };
  secret?: { runGitleaks?: (args: string[]) => Promise<string | ScanRun>; skip?: boolean };
  config?: { runTrivy?: (args: string[]) => Promise<string | ScanRun>; configDir?: string; skip?: boolean };
};

// Run the full code-security scan set against the target and compute the gate. Honest-unavailable per
// scanner; never a fabricated clean pass. Side-effect-free by default (persist=false).
export async function runCodeSecurityAssessment(orgId: string, deps: CiAssessmentDeps = {}): Promise<CiAssessment> {
  const cwd = deps.cwd ?? process.cwd();
  const persist = deps.persist ?? false;
  const threshold = deps.threshold ?? ciGateThreshold();
  const exploitableOnly = deps.exploitableOnly ?? ciGateExploitableOnly();

  const [sast, sca, secret, config] = await Promise.all([
    runSast(orgId, { cwd, persist, runSemgrep: deps.sast?.runSemgrep, skip: deps.sast?.skip }),
    runVulnScan(orgId, { cwd, persist, runNpmAudit: deps.vuln?.runNpmAudit, runTrivy: deps.vuln?.runTrivy, skipTrivy: deps.vuln?.skipTrivy, fetchKev: deps.vuln?.fetchKev, fetchEpss: deps.vuln?.fetchEpss }),
    runSecretScan(orgId, { cwd, persist, runGitleaks: deps.secret?.runGitleaks, skip: deps.secret?.skip }),
    runConfigPosture(orgId, { cwd, persist, runTrivy: deps.config?.runTrivy, configDir: deps.config?.configDir, skip: deps.config?.skip }),
  ]);

  const findings: CiFinding[] = [
    ...sast.findings.map((f): CiFinding => ({ scanner: "sast", id: f.ruleId, title: f.message, severity: f.severity, location: `${f.file}:${f.line}`, exploitable: null })),
    ...sca.findings.map((f): CiFinding => ({ scanner: "sca", id: f.id, title: f.title, severity: f.severity, location: `${f.package}@${f.version}`, exploitable: f.onKev ?? false })),
    ...secret.findings.map((f): CiFinding => ({ scanner: "secret-scan", id: f.ruleId, title: f.description, severity: f.severity, location: `${f.file}:${f.line}`, exploitable: null })),
    ...config.findings.map((f): CiFinding => ({ scanner: "config-posture", id: f.checkId, title: f.title, severity: f.severity, location: f.line != null ? `${f.target}:${f.line}` : f.target, exploitable: null })),
  ];

  const firstReason = (notScanned: string[]): string | null => notScanned[0] ?? null;
  const scanners: CiScannerState[] = [
    { scanner: "sast", status: sast.status, findingCount: sast.findings.length, reason: sast.status === "unavailable" ? firstReason(sast.coverage.notScanned) : null },
    { scanner: "sca", status: sca.status, findingCount: sca.findings.length, reason: sca.status === "unavailable" ? firstReason(sca.coverage.notScanned) : null },
    { scanner: "secret-scan", status: secret.status, findingCount: secret.findings.length, reason: secret.status === "unavailable" ? firstReason(secret.coverage.notScanned) : null },
    { scanner: "config-posture", status: config.status, findingCount: config.findings.length, reason: config.status === "unavailable" ? firstReason(config.coverage.notScanned) : null },
  ];

  const { verdict, tripped } = computeCiGate(findings, scanners, threshold, exploitableOnly);
  return { ref: deps.ref ?? "workspace", verdict, gate: { threshold, exploitableOnly }, tripped, findings, scanners };
}

// A reference GitHub Action snippet that calls the gate endpoint and fails the job on a non-pass verdict.
// White-label: it names the Korrith code-security gate, never an internal product name.
export function referenceGithubAction(endpoint = "https://<your-korrith-host>/api/ci/scan"): string {
  return [
    "# Korrith code-security gate (shift-left). Add as .github/workflows/korrith-code-security.yml",
    "name: Korrith code-security gate",
    "on: [pull_request]",
    "jobs:",
    "  code-security:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: actions/checkout@v4",
    "      - name: Run Korrith code-security gate",
    "        env:",
    "          KORRITH_TOKEN: ${{ secrets.KORRITH_SERVICE_API_TOKEN }}",
    "          KORRITH_ORG_ID: ${{ secrets.KORRITH_ORG_ID }}",
    "        run: |",
    `          resp=$(curl -sS -X POST "${endpoint}" \\`,
    '            -H "Authorization: Bearer $KORRITH_TOKEN" \\',
    '            -H "content-type: application/json" \\',
    '            -d "{\\"orgId\\":\\"$KORRITH_ORG_ID\\",\\"ref\\":\\"${{ github.sha }}\\"}")',
    '          echo "$resp"',
    '          verdict=$(echo "$resp" | python3 -c "import sys,json;print(json.load(sys.stdin).get(\'verdict\'))")',
    '          if [ "$verdict" != "pass" ]; then echo "Code-security gate did not pass: $verdict"; exit 1; fi',
  ].join("\n");
}
