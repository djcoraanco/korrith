import type { Severity } from "@prisma/client";

/*
 * Remediation-PR producer (extends the CI/CD shift-left hook). Argus computes an advisory remediation set;
 * this turns the SAFE, CONCRETE subset of it into a human-reviewable pull request. The only deterministic,
 * grounded, safe code fix the platform can apply unattended is a DEPENDENCY BUMP: an SCA finding that carries
 * a known fixed version, for a DIRECT dependency declared in package.json. Everything else (a SAST flaw, a
 * secret, an IaC misconfiguration, a transitive dependency with no direct declaration, or a CVE with no
 * published fix) is NOT a deterministic safe change and stays ADVISORY, never a code edit.
 *
 * HARD SAFETY (load-bearing): this NEVER auto-merges and NEVER applies a speculative refactor. It emits a
 * patch plus a PR proposal for human review; opening the real PR is an opt-in deploy-time integration behind
 * an injectable provider that reads honest-unavailable until a git token is wired. A fix is proposed ONLY
 * when grounded in a real finding AND a known-safe remediation; if no safe fix exists, the proposal says so,
 * never fabricates a change.
 *
 * SCORE-DISCIPLINE: producing a PR moves no score. The score moves only when a real re-scan confirms the fix
 * landed.
 */

// The shape of an SCA (dependency CVE) finding the producer reads. Mirrors the vuln-scan ScaFinding fields
// it needs; passed in so the producer is pure and testable.
export type ScaFindingInput = {
  id: string; // the finding id (CVE / GHSA), grounding the fix
  package: string;
  version: string; // the affected version / range, for the description
  fixedVersion: string | null; // the known-safe remediation, or null when no fix is published
  severity: Severity;
  title: string;
};

export type SafeFix = {
  findingId: string;
  package: string;
  section: "dependencies" | "devDependencies";
  fromRange: string; // the version range currently declared in package.json
  toVersion: string; // the concrete fixed version
  newRange: string; // the range that will be written (caret on the fixed version)
  severity: Severity;
  title: string;
};

export type AdvisoryItem = {
  findingId: string;
  package: string;
  severity: Severity;
  title: string;
  reason: string; // why this finding is advisory-only (no safe deterministic code fix)
};

export type RemediationProposal = {
  hasFixes: boolean;
  // The proposed PR metadata. NEVER auto-merged: merge is always "never (human review required)".
  branch: string;
  title: string;
  body: string;
  merge: "never (human review required)";
  // The file changes (only package.json), as before/after so a reviewer or the opener can diff/apply them.
  changes: { file: string; before: string; after: string }[];
  appliedFixes: SafeFix[];
  advisory: AdvisoryItem[];
};

// A concrete release version (x.y.z, optional prerelease/build). Pure.
const VERSION_RE = /^(\d+)\.(\d+)\.(\d+)/;
function isConcreteVersion(v: string | null | undefined): boolean {
  return typeof v === "string" && VERSION_RE.test(v.trim());
}
// Compare two version strings numerically by major.minor.patch (range markers stripped). Returns -1/0/1.
export function compareVersions(a: string, b: string): number {
  const parse = (v: string) => (v.trim().replace(/^[\^~>=v\s]+/, "").match(VERSION_RE) ?? ["0", "0", "0", "0"]).slice(1, 4).map((n) => Number(n));
  const pa = parse(a), pb = parse(b);
  for (let i = 0; i < 3; i++) { if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1; }
  return 0;
}

type Pkg = { dependencies?: Record<string, string>; devDependencies?: Record<string, string> };

// Compute the SAFE, deterministic fixes and the advisory remainder from the SCA findings against the repo's
// package.json. A finding becomes a SafeFix ONLY when: it has a concrete published fixedVersion; the package
// is a DIRECT dependency (declared in dependencies/devDependencies); and the fixed version is strictly newer
// than the declared one (never a downgrade or a no-op). Everything else is advisory with the honest reason.
export function computeSafeFixes(findings: ScaFindingInput[], packageJsonText: string): { fixes: SafeFix[]; advisory: AdvisoryItem[] } {
  let pkg: Pkg = {};
  try { pkg = JSON.parse(packageJsonText) as Pkg; } catch { pkg = {}; }
  const deps = pkg.dependencies ?? {};
  const devDeps = pkg.devDependencies ?? {};

  const fixes: SafeFix[] = [];
  const advisory: AdvisoryItem[] = [];
  // De-dupe: at most one bump per package (highest fixed version wins).
  const bestByPkg = new Map<string, SafeFix>();

  for (const f of findings) {
    const adv = (reason: string) => advisory.push({ findingId: f.id, package: f.package, severity: f.severity, title: f.title, reason });
    if (!isConcreteVersion(f.fixedVersion)) { adv("no published fixed version, so there is no safe deterministic bump (advisory only)"); continue; }
    const section: "dependencies" | "devDependencies" | null = f.package in deps ? "dependencies" : f.package in devDeps ? "devDependencies" : null;
    if (!section) { adv("not a direct dependency in package.json (transitive or absent), so a bump cannot be applied safely (advisory only)"); continue; }
    const fromRange = (section === "dependencies" ? deps : devDeps)[f.package];
    const toVersion = f.fixedVersion!.trim();
    if (compareVersions(toVersion, fromRange) <= 0) { adv(`the declared range (${fromRange}) is already at or above the fixed version ${toVersion} (no change needed)`); continue; }
    const fix: SafeFix = { findingId: f.id, package: f.package, section, fromRange, toVersion, newRange: `^${toVersion}`, severity: f.severity, title: f.title };
    const prev = bestByPkg.get(f.package);
    if (!prev || compareVersions(toVersion, prev.toVersion) > 0) bestByPkg.set(f.package, fix);
  }
  fixes.push(...bestByPkg.values());
  fixes.sort((a, b) => a.package.localeCompare(b.package));
  return { fixes, advisory };
}

// Apply the safe fixes to the package.json text, preserving its formatting style minimally (2-space indent).
// Pure: returns the new text. Only the declared dependency ranges change; nothing else is touched.
export function applyFixesToPackageJson(packageJsonText: string, fixes: SafeFix[]): string {
  const pkg = JSON.parse(packageJsonText) as Record<string, unknown>;
  for (const fix of fixes) {
    const sec = pkg[fix.section] as Record<string, string> | undefined;
    if (sec && fix.package in sec) sec[fix.package] = fix.newRange;
  }
  return JSON.stringify(pkg, null, 2) + "\n";
}

// Build the full remediation proposal. Honest: hasFixes=false when there is no safe deterministic fix; the
// body always lists what it closes (grounded in the finding id) and what stays advisory. NEVER auto-merges.
export function buildRemediationProposal(findings: ScaFindingInput[], packageJsonText: string, opts: { ref?: string } = {}): RemediationProposal {
  const { fixes, advisory } = computeSafeFixes(findings, packageJsonText);
  const ref = opts.ref ?? "main";
  const branch = `korrith/remediation${fixes.length ? "-deps" : ""}-${ref}`.replace(/[^a-zA-Z0-9._/-]/g, "-");

  if (fixes.length === 0) {
    const body = [
      "Korrith found no SAFE, deterministic code fix to apply for this ref.",
      "Every code-security finding here is advisory-only (no published dependency bump grounds an automatic, safe change). Review the recommendations in the report; nothing was changed.",
      ...(advisory.length ? ["", "Advisory (no safe auto-fix):", ...advisory.map((a) => `- ${a.package}: ${a.title} (${a.severity}) closes ${a.findingId} only by review - ${a.reason}`)] : []),
    ].join("\n");
    return { hasFixes: false, branch, title: "Korrith: no safe automatic remediation available", body, merge: "never (human review required)", changes: [], appliedFixes: [], advisory };
  }

  const after = applyFixesToPackageJson(packageJsonText, fixes);
  const bumpLines = fixes.map((f) => `- Bump \`${f.package}\` from \`${f.fromRange}\` to \`${f.newRange}\`, closing ${f.findingId} (${f.title}, ${f.severity}).`);
  const body = [
    "This pull request was prepared by the Korrith code-security gate. It applies ONLY safe, deterministic dependency bumps, each grounded in a real finding and a known fixed version. It is for HUMAN review and must not be auto-merged; the security score moves only when a re-scan confirms the fix landed.",
    "",
    "Fixes applied (package.json only):",
    ...bumpLines,
    ...(advisory.length ? ["", "Left as advisory (NOT changed, no safe automatic fix):", ...advisory.map((a) => `- ${a.package}: ${a.title} (${a.severity}, ${a.findingId}) - ${a.reason}`)] : []),
  ].join("\n");
  const title = `Korrith: bump ${fixes.length} vulnerable depend${fixes.length === 1 ? "ency" : "encies"} to the fixed version`;
  return { hasFixes: true, branch, title, body, merge: "never (human review required)", changes: [{ file: "package.json", before: packageJsonText, after }], appliedFixes: fixes, advisory };
}

// ---- Injectable PR opener (opt-in, honest-unavailable until a git provider is wired at deploy) ----------

export type PrOpenResult = { opened: boolean; url: string | null; reason: string };
export type PrOpener = { id: string; configured: boolean; open: (proposal: RemediationProposal) => Promise<PrOpenResult> };

// The default opener is honest-unavailable: opening a real PR needs a git token + repo wired at the deploy
// boundary (an opt-in integration). Until then the proposal/patch is returned for the operator to apply, and
// NOTHING is auto-merged.
export const unavailablePrOpener: PrOpener = {
  id: "none",
  configured: false,
  open: async () => ({ opened: false, url: null, reason: "no git provider is configured for automatic PR creation; the patch is returned for review and manual application" }),
};

export function isPrOpenerConfigured(env: NodeJS.ProcessEnv = process.env): boolean {
  return Boolean(env.KORRITH_REMEDIATION_GIT_TOKEN && env.KORRITH_REMEDIATION_GIT_REPO);
}

// Open a remediation PR through the provider, or return honest-unavailable. NEVER merges: the provider only
// opens a draft/PR for review. A proposal with no fixes is never opened (nothing to change).
export async function openRemediationPR(proposal: RemediationProposal, opener: PrOpener = unavailablePrOpener): Promise<PrOpenResult> {
  if (!proposal.hasFixes) return { opened: false, url: null, reason: "no safe fix to open a PR for" };
  if (!opener.configured) return unavailablePrOpener.open(proposal);
  return opener.open(proposal);
}
