import { execFile } from "node:child_process";

import type { Prisma, Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { recordEvent } from "@/lib/events";
import { currentCapabilitySignal } from "@/lib/sweep-abort";
import { buildReachabilityIndex, type ReachabilityIndex, type ReachabilityLabel, type ReachabilitySplit } from "@/lib/agents/reachability";
import { assessPackageSupplyChain, type PackageSupplyChainAssessment, type PackageSupplyChainDeps } from "@/lib/agents/package-supply-chain";

/*
 * sbom: a real software bill of materials (SBOM) plus a VEX layer on the Korrith
 * deployment's own software, the next Layer 2 capability and a sibling of vuln-scan
 * and secret-scan (estate-own software, estate-only by construction). It reuses the
 * Trivy binary already in the runtime image to produce a full CycloneDX component
 * inventory (Trivy image on TRIVY_IMAGE_REF when set, otherwise Trivy fs on the app)
 * and captures, for every real component: name, version, type (OS package vs
 * language dependency) and the license where Trivy reports it.
 *
 * VEX (honest): the same Trivy scan that vuln-scan reads also attaches the known
 * CVEs to their components, so the SBOM annotates each affected component with a
 * standard VEX status. vuln-scan remains the OWNER of the CVE findings; the SBOM
 * does NOT duplicate them as new findings, it only cross-references and labels them.
 * VEX status is honest and never overclaims: a vulnerability with a published fix is
 * "affected" (clearly affected, remediation available); one with no published fix is
 * "under_investigation" (exploitability/mitigation still being determined). We never
 * set "not_affected" automatically (real reachability analysis is a later
 * strengthener), and never "fixed" for a vulnerability the scanner still observes in
 * the installed version.
 *
 * Findings discipline: the SBOM is primarily an inventory, not a finding generator.
 * It raises an ESTATE-ONLY operational finding (entityType "platform") only for a
 * real, defensible condition: a copyleft/risky license actually present, or SBOM
 * coverage genuinely unavailable. The CVEs stay owned by vuln-scan.
 */

export const SBOM_AGENT = "sbom";

export type SbomComponentKind = "os" | "library";
export type VexStatus = "affected" | "under_investigation" | "fixed" | "not_affected";

export type SbomComponent = {
  ref: string; // CycloneDX bom-ref (or purl) identifying the component
  name: string;
  version: string;
  kind: SbomComponentKind; // OS package vs language dependency
  license: string | null; // the license Trivy reports, or null when not reported
  purlType: string; // the package ecosystem (npm, apk, gobinary, ...)
};

export type SbomVuln = {
  id: string; // CVE/GHSA id
  ref: string; // bom-ref of the affected component
  severity: Severity;
  fixedVersion: string | null;
};

// A component with its cross-referenced CVEs and the attached VEX status. The
// reachability label is honest dependency-USAGE context (is the package even used),
// NOT an exploitability verdict; the VEX status stays under_investigation regardless.
export type VexComponent = {
  name: string;
  version: string;
  kind: SbomComponentKind;
  cves: { id: string; severity: Severity; vex: VexStatus }[];
  reachability: ReachabilityLabel;
};

// The honest outcome of an SBOM run, never conflating a real inventory with a
// failed scan:
//   generated   - Trivy produced a real CycloneDX inventory (the all-clear)
//   unavailable - Trivy could not run (binary missing, DB unreachable, no access)
export type SbomStatus = "generated" | "unavailable";

export type SbomSummary = {
  status: SbomStatus;
  componentCount: number; // M: total components inventoried
  licensedCount: number; // N: components for which the scanner resolved a license
  byType: { os: number; library: number };
  withCves: number; // components carrying at least one known CVE
  vex: Record<VexStatus, number>; // per-status count across all affected components
  licenses: { name: string; count: number }[]; // license posture over the RESOLVED subset, most common first
  copyleft: string[]; // copyleft/restrictive licenses present AMONG THE RESOLVED subset
  vexList: VexComponent[]; // the affected components, with their CVEs and VEX status
  // Dependency reachability CONTEXT over the npm library components (is the package even
  // used), never an exploitability verdict. available is false when the tree/import scan
  // could not be read, in which case every label is "reachability unknown".
  reachability: ReachabilitySplit & { available: boolean; directCount: number; importedCount: number; npmLibraries: number };
  scanners: string[];
  scanned: string[];
  notScanned: string[];
};

export type SbomResult = {
  summary: SbomSummary;
  components: SbomComponent[];
  vulns: SbomVuln[];
  vex: VexComponent[];
  bom: unknown | null; // the real CycloneDX document, for export; null when unavailable
  // The package-supply-chain integrity assessment over the inventoried dependencies (known-malicious,
  // typosquat, provenance), with its honest-unavailable state for the unwired sources.
  supplyChain: PackageSupplyChainAssessment;
};

// The honest-empty assessment used when there is no inventory to assess (status unavailable): nothing is
// asserted, and both the feed and the provenance reader read honest-unavailable, never a fabricated clean.
const EMPTY_SUPPLY_CHAIN: PackageSupplyChainAssessment = { malicious: [], maliciousAvailable: false, typosquats: [], provenance: { available: false, missing: 0, weak: 0, verified: 0 } };

// ---- CycloneDX parsing (pure, exported so it is tested without the binary) -----

function vexSeverity(s: string): Severity {
  switch ((s || "").toLowerCase()) {
    case "critical": return "critical";
    case "high": return "high";
    case "medium": return "medium";
    case "low": return "low";
    default: return "info";
  }
}

// OS package vs language dependency, from the purl ecosystem (preferred) or the
// Trivy package-type property. OS package managers (apk/deb/rpm and distro names)
// are OS; everything else (npm, golang, pypi, gem, maven, ...) is a language dep.
const OS_PURL_TYPES = new Set(["apk", "deb", "rpm", "alpine", "debian", "ubuntu", "redhat", "rocky", "alma", "amazon", "oracle", "suse", "photon", "chainguard", "wolfi"]);

export function classifyComponentKind(purlType: string): SbomComponentKind {
  return OS_PURL_TYPES.has((purlType || "").toLowerCase()) ? "os" : "library";
}

// The package ecosystem from a purl ("pkg:npm/foo@1.2.3" -> "npm"), or "" when the
// purl is absent or unparseable.
function purlEcosystem(purl: string | null | undefined): string {
  if (!purl) return "";
  const m = /^pkg:([^/]+)\//.exec(purl);
  return m ? m[1].toLowerCase() : "";
}

function componentLicense(c: Record<string, unknown>): string | null {
  const lic = c.licenses;
  if (!Array.isArray(lic)) return null;
  for (const entry of lic) {
    if (!entry || typeof entry !== "object") continue;
    const e = entry as Record<string, unknown>;
    if (typeof e.expression === "string" && e.expression.trim()) return e.expression.trim();
    const l = e.license && typeof e.license === "object" ? (e.license as Record<string, unknown>) : null;
    if (l) {
      if (typeof l.id === "string" && l.id.trim()) return l.id.trim();
      if (typeof l.name === "string" && l.name.trim()) return l.name.trim();
    }
  }
  return null;
}

function propValue(props: unknown, name: string): string | null {
  if (!Array.isArray(props)) return null;
  for (const p of props) {
    if (p && typeof p === "object") {
      const pr = p as Record<string, unknown>;
      if (pr.name === name && typeof pr.value === "string") return pr.value;
    }
  }
  return null;
}

// Parse a Trivy CycloneDX document into the component inventory. Pure; tolerant of
// the shape variations across Trivy versions. The metadata.component (the scan
// target root) is not a real dependency and is excluded.
export function parseCycloneDxComponents(bom: Record<string, unknown>): SbomComponent[] {
  const comps = Array.isArray(bom.components) ? bom.components : [];
  const rootRef =
    bom.metadata && typeof bom.metadata === "object"
      ? ((bom.metadata as Record<string, unknown>).component && typeof (bom.metadata as Record<string, unknown>).component === "object"
          ? String(((bom.metadata as Record<string, unknown>).component as Record<string, unknown>)["bom-ref"] ?? "")
          : "")
      : "";
  const out: SbomComponent[] = [];
  const seen = new Set<string>();
  for (const cRaw of comps) {
    if (!cRaw || typeof cRaw !== "object") continue;
    const c = cRaw as Record<string, unknown>;
    const name = typeof c.name === "string" ? c.name : null;
    if (!name) continue;
    const purl = typeof c.purl === "string" ? c.purl : null;
    const ref = String(c["bom-ref"] ?? purl ?? `${name}@${c.version ?? ""}`);
    if (ref === rootRef) continue; // the scan target root, not a dependency
    if (seen.has(ref)) continue;
    seen.add(ref);
    // Ecosystem from the purl first, then Trivy's PkgType property as a fallback.
    const eco = purlEcosystem(purl) || (propValue(c.properties, "aquasecurity:trivy:PkgType") ?? "").toLowerCase();
    out.push({
      ref,
      name,
      version: typeof c.version === "string" ? c.version : "",
      kind: classifyComponentKind(eco),
      license: componentLicense(c),
      purlType: eco,
    });
  }
  return out;
}

// The fixed version a vulnerability advisory points at, read from the CycloneDX
// VEX affects[].versions[] (a version marked "unaffected" is the fix), then Trivy's
// FixedVersion property, then a "Upgrade ... to X" recommendation. Null when no fix
// is published (which drives the honest "under_investigation" VEX default).
function vulnFixedVersion(v: Record<string, unknown>): string | null {
  const affects = Array.isArray(v.affects) ? v.affects : [];
  for (const a of affects) {
    if (!a || typeof a !== "object") continue;
    const versions = (a as Record<string, unknown>).versions;
    if (!Array.isArray(versions)) continue;
    for (const ver of versions) {
      if (ver && typeof ver === "object") {
        const vr = ver as Record<string, unknown>;
        if (vr.status === "unaffected" && typeof vr.version === "string" && vr.version.trim()) return vr.version.trim();
      }
    }
  }
  const prop = propValue(v.properties, "aquasecurity:trivy:FixedVersion");
  if (prop && prop.trim()) return prop.trim();
  const rec = typeof v.recommendation === "string" ? v.recommendation : "";
  const m = /upgrade[^.]*?\bto\s+v?([0-9][\w.\-+]*)/i.exec(rec);
  return m ? m[1] : null;
}

// Parse the CycloneDX vulnerabilities[] into per-component CVE references. Each
// vulnerability's affects[].ref points at a component bom-ref.
export function parseCycloneDxVulns(bom: Record<string, unknown>): SbomVuln[] {
  const vulns = Array.isArray(bom.vulnerabilities) ? bom.vulnerabilities : [];
  const out: SbomVuln[] = [];
  const seen = new Set<string>();
  for (const vRaw of vulns) {
    if (!vRaw || typeof vRaw !== "object") continue;
    const v = vRaw as Record<string, unknown>;
    const id = typeof v.id === "string" ? v.id : null;
    if (!id) continue;
    // Severity from the highest-confidence rating Trivy provides.
    let sev = "unknown";
    const ratings = Array.isArray(v.ratings) ? v.ratings : [];
    for (const r of ratings) {
      if (r && typeof r === "object" && typeof (r as Record<string, unknown>).severity === "string") {
        sev = String((r as Record<string, unknown>).severity);
        break;
      }
    }
    const fixedVersion = vulnFixedVersion(v);
    const affects = Array.isArray(v.affects) ? v.affects : [];
    for (const a of affects) {
      if (!a || typeof a !== "object") continue;
      const ref = String((a as Record<string, unknown>).ref ?? "");
      if (!ref) continue;
      const key = `${ref}:${id}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ id, ref, severity: vexSeverity(sev), fixedVersion });
    }
  }
  return out;
}

// The honest VEX default for a scanner-detected vulnerability: a published fix makes
// the component clearly affected with a remediation available ("affected"); without
// a published fix, exploitability/mitigation is still being determined
// ("under_investigation"). Never "not_affected" automatically, never auto "fixed".
export function vexStatusFor(v: SbomVuln): VexStatus {
  return v.fixedVersion ? "affected" : "under_investigation";
}

// Copyleft / commercially-risky license families, flagged only when actually
// present in the inventory. Pure string match on the reported license name.
const COPYLEFT_RE = /\b(a?gpl|lgpl|mpl|epl|cddl|eupl|osl|cpal|sspl)\b/i;
export function isCopyleftLicense(name: string | null | undefined): boolean {
  return !!name && COPYLEFT_RE.test(name);
}

// Build the summary + VEX cross-reference from a parsed inventory. Pure.
// Whether a component belongs to the JavaScript/npm tree the reachability scan covers.
// A non-npm ecosystem (OS package, Go, Python) is honestly "reachability unknown".
function isNpmComponent(c: SbomComponent): boolean {
  return c.purlType === "npm";
}

export function summarizeSbom(
  components: SbomComponent[],
  vulns: SbomVuln[],
  coverage: { scanned: string[]; notScanned: string[]; scanners: string[] },
  status: SbomStatus,
  reach?: ReachabilityIndex
): { summary: SbomSummary; vex: VexComponent[] } {
  // Reachability context over the components (is the package even used). When no index
  // is supplied (or it could not read the tree) every label is "reachability unknown",
  // never a fabricated direct/transitive split.
  const ix = reach ?? buildReachabilityIndex(process.cwd(), { direct: null });
  const labelFor = (c: SbomComponent): ReachabilityLabel => ix.classify(c.name, isNpmComponent(c));
  const npmLibraries = components.filter(isNpmComponent).length;
  const reachSplit = ix.split(components.map((c) => ({ name: c.name, isNpm: isNpmComponent(c) })));
  const byType = { os: 0, library: 0 };
  const licenseCounts = new Map<string, number>();
  const copyleft = new Set<string>();
  // N (licensedCount): components the scanner actually resolved a license for. The
  // license distribution and the copyleft assessment cover ONLY this resolved subset,
  // never the full inventory, so the surfaces label it honestly as N of M.
  let licensedCount = 0;
  for (const c of components) {
    byType[c.kind] += 1;
    if (c.license) {
      licensedCount += 1;
      licenseCounts.set(c.license, (licenseCounts.get(c.license) ?? 0) + 1);
      if (isCopyleftLicense(c.license)) copyleft.add(c.license);
    }
  }

  // Group the CVEs by affected component and attach the VEX status.
  const byRef = new Map<string, SbomComponent>();
  for (const c of components) byRef.set(c.ref, c);
  const vexByRef = new Map<string, VexComponent>();
  const vex: Record<VexStatus, number> = { affected: 0, under_investigation: 0, fixed: 0, not_affected: 0 };
  for (const v of vulns) {
    const comp = byRef.get(v.ref);
    if (!comp) continue;
    const status2 = vexStatusFor(v);
    vex[status2] += 1;
    let entry = vexByRef.get(v.ref);
    if (!entry) {
      entry = { name: comp.name, version: comp.version, kind: comp.kind, cves: [], reachability: labelFor(comp) };
      vexByRef.set(v.ref, entry);
    }
    if (!entry.cves.some((x) => x.id === v.id)) entry.cves.push({ id: v.id, severity: v.severity, vex: status2 });
  }

  const licenses = [...licenseCounts.entries()]
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));

  // Affected components, most severe CVE first, then most CVEs first.
  const sevRank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const vexList = [...vexByRef.values()].sort((a, b) => {
    const aMin = Math.min(...a.cves.map((c) => sevRank[c.severity]));
    const bMin = Math.min(...b.cves.map((c) => sevRank[c.severity]));
    return aMin - bMin || b.cves.length - a.cves.length || a.name.localeCompare(b.name);
  });

  const summary: SbomSummary = {
    status,
    componentCount: components.length,
    licensedCount,
    byType,
    withCves: vexByRef.size,
    vex,
    licenses,
    copyleft: [...copyleft].sort(),
    vexList,
    reachability: { ...reachSplit, available: ix.available, directCount: ix.directCount, importedCount: ix.importedCount, npmLibraries },
    scanners: coverage.scanners,
    scanned: coverage.scanned,
    notScanned: coverage.notScanned,
  };
  return { summary, vex: vexList };
}

// ---- the runner -------------------------------------------------------------

// Is the Trivy binary available? (Installed in the production image; absent in the
// sandbox, where the release binary and its DB cannot be fetched.)
function trivyAvailable(): Promise<boolean> {
  return new Promise((resolve) => {
    execFile("trivy", ["--version"], { timeout: 8000 }, (err) => resolve(!err));
  });
}

// Default Trivy CycloneDX runner. Never throws; returns "" on failure. --list-all-pkgs
// makes Trivy emit EVERY component (not only vulnerable ones) so the inventory is
// complete. The runner uses it in two passes: an inventory pass (--scanners license)
// that needs NO online vuln database, and a best-effort CVE cross-ref pass
// (--scanners vuln) that does, so the inventory lights up even when the DB is
// unreachable (see runSbom).
function defaultTrivy(args: string[]): Promise<string> {
  return new Promise((resolve) => {
    execFile("trivy", args, { timeout: 180_000, maxBuffer: 128 * 1024 * 1024, signal: currentCapabilitySignal() }, (_err, stdout) => {
      resolve(stdout || "");
    });
  });
}

// A CycloneDX document only counts as a real run when it parses and is shaped like a
// CycloneDX BOM (bomFormat present, components an array). A failed run does not, so a
// scan that could not run is never read as an empty-but-clean inventory.
function parseBom(raw: string): Record<string, unknown> | null {
  try {
    const d = JSON.parse(raw) as Record<string, unknown>;
    if (d && d.bomFormat === "CycloneDX" && Array.isArray(d.components)) return d;
    return null;
  } catch {
    return null;
  }
}

export async function runSbom(
  orgId: string,
  opts: {
    cwd?: string;
    runTrivy?: (args: string[]) => Promise<string>;
    skip?: boolean;
  } & PackageSupplyChainDeps = {}
): Promise<SbomResult> {
  const cwd = opts.cwd ?? process.cwd();
  const runTrivy = opts.runTrivy ?? defaultTrivy;

  const scanned: string[] = [];
  const notScanned: string[] = [];
  const scanners: string[] = [];
  let bom: Record<string, unknown> | null = null;
  const components: SbomComponent[] = [];
  const vulns: SbomVuln[] = [];
  const seenComp = new Set<string>();
  const seenVuln = new Set<string>();

  const mergeComponents = (parsed: Record<string, unknown>) => {
    for (const c of parseCycloneDxComponents(parsed)) {
      if (seenComp.has(c.ref)) continue;
      seenComp.add(c.ref);
      components.push(c);
    }
  };
  const mergeVulns = (parsed: Record<string, unknown>) => {
    for (const v of parseCycloneDxVulns(parsed)) {
      const k = `${v.ref}:${v.id}`;
      if (seenVuln.has(k)) continue;
      seenVuln.add(k);
      vulns.push(v);
    }
  };

  const imageRef = process.env.TRIVY_IMAGE_REF;
  const trivyOk = !opts.skip && (opts.runTrivy != null || (await trivyAvailable()));
  if (trivyOk) {
    // PASS 1 - INVENTORY (needs NO online vuln database). The component inventory and
    // licenses come from the license scanner, so the SBOM inventory lights up even
    // when the Trivy vuln-DB registry is unreachable.
    try {
      const invOut = await runTrivy(["fs", "--quiet", "--format", "cyclonedx", "--list-all-pkgs", "--scanners", "license", "--skip-db-update", cwd]);
      const invBom = parseBom(invOut);
      if (invBom) {
        mergeComponents(invBom);
        bom = invBom;
        scanned.push("app dependency tree on disk (Trivy fs inventory, no vuln DB)");
        scanners.push("trivy");
        if (imageRef) {
          const imgOut = await runTrivy(["image", "--quiet", "--format", "cyclonedx", "--list-all-pkgs", "--scanners", "license", "--skip-db-update", imageRef]);
          const imgBom = parseBom(imgOut);
          if (imgBom) {
            mergeComponents(imgBom);
            bom = imgBom;
            scanned.push(`container image ${imageRef} (Trivy image inventory)`);
          } else {
            notScanned.push(`container image ${imageRef} (Trivy image inventory produced no result)`);
          }
        } else {
          notScanned.push("container image inventory (no TRIVY_IMAGE_REF configured)");
        }
      } else {
        notScanned.push("component inventory (Trivy ran but produced no inventory)");
      }
    } catch {
      notScanned.push("component inventory (Trivy failed to run)");
    }

    // PASS 2 - VEX CVE CROSS-REF (the ONLY part that needs the online vuln database):
    // best-effort. If the DB is unreachable the inventory above still stands and the
    // VEX layer is honestly empty, never a false all-clear. Runs only after a real
    // inventory so the SBOM is never gated on the DB.
    if (scanners.includes("trivy")) {
      try {
        const vexOut = await runTrivy(["fs", "--quiet", "--format", "cyclonedx", "--list-all-pkgs", "--scanners", "vuln", cwd]);
        const vexBom = parseBom(vexOut);
        if (vexBom) {
          mergeVulns(vexBom);
          bom = vexBom; // the richer BOM (with vulnerabilities) is the canonical export
          scanned.push("CVE cross-ref (Trivy vuln DB)");
          if (imageRef) {
            const vexImg = await runTrivy(["image", "--quiet", "--format", "cyclonedx", "--list-all-pkgs", "--scanners", "vuln", imageRef]);
            const vexImgBom = parseBom(vexImg);
            if (vexImgBom) {
              mergeVulns(vexImgBom);
              bom = vexImgBom;
            }
          }
        } else {
          notScanned.push("CVE cross-ref (Trivy vuln DB unreachable; inventory generated, VEX empty)");
        }
      } catch {
        notScanned.push("CVE cross-ref (Trivy vuln scan failed; inventory generated, VEX empty)");
      }
    }
  } else {
    notScanned.push("component inventory (Trivy not installed in this environment)");
  }

  // Honest outcome: a real inventory requires Trivy to have actually produced a
  // CycloneDX document (the inventory pass, which does not need the vuln DB). With no
  // scanner, the state is unavailable, never an empty (and misleading) clean inventory.
  const status: SbomStatus = scanners.length === 0 ? "unavailable" : "generated";
  // Dependency reachability context (is the package even used), from the real dependency
  // tree and a static import scan of the app source. Never an exploitability verdict.
  const reach = buildReachabilityIndex(cwd);
  const { summary, vex } = summarizeSbom(components, vulns, { scanned, notScanned, scanners }, status, reach);

  // Package-supply-chain integrity (known-malicious / typosquat / provenance) over the inventoried
  // dependencies. Only assessed when a real inventory was generated; with no inventory there is nothing to
  // check and the assessment stays the honest-empty, honest-unavailable shape.
  const supplyChain = status === "generated"
    ? await assessPackageSupplyChain(components, { maliciousProvider: opts.maliciousProvider, provenanceReader: opts.provenanceReader, popular: opts.popular })
    : EMPTY_SUPPLY_CHAIN;

  await recordSbomRun(orgId, summary, bom, supplyChain);
  return { summary, components, vulns, vex, bom, supplyChain };
}

// Record the SBOM run: a summary coverage event (read by the agent card and the
// readout panels), the full CycloneDX document as a separate event (read only by the
// export route, so the hot path never loads the whole BOM), and an ESTATE-ONLY
// operational finding only for a real, defensible condition. Supersedes the prior
// SBOM findings first so a re-run reflects current state rather than piling up.
export async function recordSbomRun(orgId: string, summary: SbomSummary, bom: unknown | null, supplyChain: PackageSupplyChainAssessment = EMPTY_SUPPLY_CHAIN): Promise<void> {
  const clean = (s: string) => s.replace(/\s*[—–]\s*/g, " - ").replace(/\s{2,}/g, " ").trim();

  // The event is recorded FIRST so its id is the proof stored on any finding the Layer
  // 2 verification loop resolves this sweep.
  const ev = await recordEvent({
    orgId,
    source: SBOM_AGENT,
    type: "sbom.generated",
    severity: "info",
    entityType: "platform",
    entityId: orgId,
    payload: {
      status: summary.status,
      componentCount: summary.componentCount,
      licensedCount: summary.licensedCount,
      byType: summary.byType,
      withCves: summary.withCves,
      vex: summary.vex,
      licenses: summary.licenses.slice(0, 24),
      copyleft: summary.copyleft,
      // The affected-component list for the readout, capped so the hot path stays
      // light; the full inventory and CVE detail live in the CycloneDX document.
      vexList: summary.vexList.slice(0, 40),
      // Dependency reachability context (is the package even used), never exploitability.
      reachability: summary.reachability,
      scanners: summary.scanners,
      scanned: summary.scanned,
      notScanned: summary.notScanned,
      // Package-supply-chain integrity state (counts + honest-unavailable flags for the unwired sources).
      // The honest-unavailable flags are surfaced as STATE here, never as a fabricated clean.
      supplyChain: {
        maliciousAvailable: supplyChain.maliciousAvailable,
        maliciousCount: supplyChain.malicious.length,
        malicious: supplyChain.malicious.slice(0, 40),
        typosquatCount: supplyChain.typosquats.length,
        typosquats: supplyChain.typosquats.slice(0, 40),
        provenance: supplyChain.provenance,
      },
    },
  });

  const inputs: CapabilityFindingInput[] = [];

  // Package-supply-chain integrity findings (estate-only, like the rest of the SBOM). Only a REAL positive is
  // a finding; the unwired feed / reader is honest-unavailable STATE in the payload above, never a finding
  // and never a fabricated clean.
  if (summary.status === "generated") {
    // (1) A confirmed known-malicious dependency is a high-severity finding and a compromise node in the
    // exposure graph (treated like host-malware: a real, defensible positive). The title carries the
    // CONFIRMED phrase the exposure graph keys on.
    for (const m of supplyChain.malicious.slice(0, 40)) {
      inputs.push({
        title: clean(`Malicious package confirmed: ${m.name}@${m.version} (${m.reason})`).slice(0, 200),
        severity: "high",
        recommendation: clean(`The dependency ${m.name}@${m.version} (${m.ecosystem}) matches a known-malicious-package advisory (${m.source} ${m.advisoryId}: ${m.reason}). A malicious dependency is a compromise of the build and runtime. Remove or replace it immediately, rotate any secrets the build could have exposed, and re-scan. Maps to CIS Control 16 (Application Software Security), NIST SP 800-53 SR-3/SR-4/SR-11 (supply chain risk) and SI-3, ISO 27001 A.8.28.`),
      });
    }
    // (2) High-confidence typosquats are advisory-tier: a real near-miss of a popular package surfaces, but
    // it does not move the score and is not an exposure-graph node. Low-confidence (detected-not-confirmed)
    // typosquats stay in the payload only, never a finding (the confidence model prevents over-flagging).
    for (const t of supplyChain.typosquats.filter((x) => x.confidence === "high").slice(0, 40)) {
      inputs.push({
        title: clean(`Possible typosquat dependency: ${t.name} resembles ${t.nearest}`).slice(0, 200),
        severity: "low",
        recommendation: clean(`The dependency ${t.name} (${t.ecosystem}) is a one-edit near-miss of the popular package ${t.nearest}, a common typosquat pattern. Confirm ${t.name} is the package you intended (a legitimately-similar name is possible); if it is not, remove it and install the intended package. Advisory only: this does not assert compromise. Maps to CIS Control 16, NIST SP 800-53 SR-3/SR-4, ISO 27001 A.8.28.`),
      });
    }
    // (3) Missing or weak SLSA build provenance is advisory-tier, raised ONLY when the provenance reader
    // actually ran (available); an unwired reader is honest-unavailable state, never a missing-provenance
    // finding off nothing.
    if (supplyChain.provenance.available && supplyChain.provenance.missing + supplyChain.provenance.weak > 0) {
      const gap = supplyChain.provenance.missing + supplyChain.provenance.weak;
      inputs.push({
        title: clean(`Build provenance (SLSA) missing or weak for ${gap} dependenc${gap === 1 ? "y" : "ies"}`).slice(0, 200),
        severity: "low",
        recommendation: clean(`${supplyChain.provenance.missing} dependenc${supplyChain.provenance.missing === 1 ? "y has" : "ies have"} no verifiable build-provenance attestation and ${supplyChain.provenance.weak} ${supplyChain.provenance.weak === 1 ? "has" : "have"} weak provenance, so their build integrity cannot be verified. Prefer dependencies that publish signed SLSA provenance and verify it in the build. Advisory only. Maps to CIS Control 16, NIST SP 800-53 SR-4 (provenance) and SR-11, ISO 27001 A.8.28.`),
      });
    }
  }

  // A copyleft/risky license actually present is a real, defensible governance
  // finding (estate-only). The CVEs are NOT raised here; they stay owned by vuln-scan.
  if (summary.status === "generated" && summary.copyleft.length) {
    inputs.push({
      title: clean(`Copyleft license present in the software inventory (${summary.copyleft.join(", ")})`).slice(0, 200),
      severity: "low",
      recommendation: clean(`The SBOM resolved ${summary.copyleft.length} copyleft/restrictive license${summary.copyleft.length === 1 ? "" : "s"} (${summary.copyleft.join(", ")}) among the ${summary.licensedCount} of ${summary.componentCount} components whose license the scanner resolved. Context, not a blanket alarm: a dual-licensed component (e.g. MIT OR GPL) lets you elect the permissive license with no copyleft obligation; an LGPL native library is acceptable for a self-hosted deployment that does not redistribute the binary; a data license (e.g. CC-BY) requires attribution only. Review redistribution obligations with counsel where redistribution actually applies. This is a licensing/compliance note, not an external security weakness.`),
    });
  } else if (summary.status === "unavailable") {
    // Coverage genuinely unavailable: an honest assurance gap, never a clean bill.
    inputs.push({
      title: "SBOM coverage unavailable",
      severity: "low",
      recommendation: clean("A software bill of materials could not be generated because the inventory scanner (Trivy) could not run in this environment. No component inventory or VEX status is asserted. Confirm Trivy is installed and can reach its database on the estate host, then re-run."),
    });
  }

  await reconcileCapabilityFindings(
    orgId,
    { sourceAgent: SBOM_AGENT, entityType: "platform", entityId: orgId },
    { scanRan: summary.status !== "unavailable", findings: inputs, scanEventId: ev.id }
  );

  // The full CycloneDX document, stored separately so the export can serve a real
  // bill of materials without re-running Trivy and without bloating the hot path.
  if (bom) {
    await recordEvent({
      orgId,
      source: SBOM_AGENT,
      type: "sbom.document",
      severity: "info",
      entityType: "platform",
      entityId: orgId,
      payload: { bom } as Prisma.InputJsonValue,
    });
  }
}

// ---- state read back --------------------------------------------------------

// The latest recorded SBOM summary for this org, or null when none has ever run.
// Drives the honest agent card and the readout panels: a real "generated" inventory
// reads "live"; a run that could not produce an inventory reads "unavailable", never
// a fabricated clean inventory.
export async function sbomState(orgId: string): Promise<SbomSummary | null> {
  const ev = await prisma.event.findFirst({
    where: { orgId, source: SBOM_AGENT, type: "sbom.generated" },
    orderBy: { createdAt: "desc" },
    select: { payload: true },
  });
  if (!ev) return null;
  const p = (ev.payload ?? {}) as Record<string, unknown>;
  const status: SbomStatus = p.status === "generated" || p.status === "unavailable" ? p.status : "unavailable";
  const byTypeRaw = (p.byType && typeof p.byType === "object" ? p.byType : {}) as Record<string, unknown>;
  const vexRaw = (p.vex && typeof p.vex === "object" ? p.vex : {}) as Record<string, unknown>;
  const num = (v: unknown) => (typeof v === "number" ? v : 0);
  return {
    status,
    componentCount: num(p.componentCount),
    licensedCount: num(p.licensedCount),
    byType: { os: num(byTypeRaw.os), library: num(byTypeRaw.library) },
    withCves: num(p.withCves),
    vex: {
      affected: num(vexRaw.affected),
      under_investigation: num(vexRaw.under_investigation),
      fixed: num(vexRaw.fixed),
      not_affected: num(vexRaw.not_affected),
    },
    licenses: Array.isArray(p.licenses) ? (p.licenses as { name: string; count: number }[]).filter((l) => l && typeof l.name === "string") : [],
    copyleft: Array.isArray(p.copyleft) ? (p.copyleft as unknown[]).map(String) : [],
    vexList: Array.isArray(p.vexList) ? (p.vexList as VexComponent[]).filter((v) => v && typeof v.name === "string" && Array.isArray(v.cves)) : [],
    reachability: readReachability(p.reachability),
    scanners: Array.isArray(p.scanners) ? (p.scanners as unknown[]).map(String) : [],
    scanned: Array.isArray(p.scanned) ? (p.scanned as unknown[]).map(String) : [],
    notScanned: Array.isArray(p.notScanned) ? (p.notScanned as unknown[]).map(String) : [],
  };
}

// Read back the persisted reachability split honestly: a payload from before this
// field existed (or any malformed value) degrades to an unavailable, all-unknown split,
// never a fabricated direct/transitive count.
function readReachability(v: unknown): SbomSummary["reachability"] {
  const r = (v && typeof v === "object" ? v : {}) as Record<string, unknown>;
  const num = (x: unknown) => (typeof x === "number" ? x : 0);
  return {
    available: r.available === true,
    directImported: num(r.directImported),
    transitive: num(r.transitive),
    presentNotImported: num(r.presentNotImported),
    unknown: num(r.unknown),
    directCount: num(r.directCount),
    importedCount: num(r.importedCount),
    npmLibraries: num(r.npmLibraries),
  };
}

// A successful SBOM run (a real inventory) ran for this org. Drives "live where it
// actually ran": false when no run, or the run could not produce an inventory.
export async function sbomHasRun(orgId: string): Promise<boolean> {
  const s = await sbomState(orgId);
  return s != null && s.status === "generated";
}

// The single, canonical interpretation of an SBOM summary as a surface state. BOTH
// the agents catalog card and the cybersecurity-page tile read the same sbomState and
// classify it through this one helper, so the two surfaces can never contradict (the
// prod symptom was a tile reading "unavailable" while the card read "live"): a real
// latest run reads "live", a run that could not produce an inventory reads
// "unavailable", and before any run it reads "available". Pure.
export type SbomSurfaceState = "live" | "available" | "unavailable";
export function sbomSurfaceState(s: SbomSummary | null): SbomSurfaceState {
  if (!s) return "available";
  return s.status === "unavailable" ? "unavailable" : "live";
}

// The latest real CycloneDX document for this org, for the SBOM export. Null when no
// SBOM has been generated (so the export degrades to an honest unavailable, never a
// fabricated bill of materials).
export async function latestSbomDocument(orgId: string): Promise<Record<string, unknown> | null> {
  const ev = await prisma.event.findFirst({
    where: { orgId, source: SBOM_AGENT, type: "sbom.document" },
    orderBy: { createdAt: "desc" },
    select: { payload: true },
  });
  if (!ev) return null;
  const p = (ev.payload ?? {}) as Record<string, unknown>;
  return p.bom && typeof p.bom === "object" ? (p.bom as Record<string, unknown>) : null;
}

// ---- Q3c -- CODE / FIRMWARE SIGNING PQ READINESS (honest-unavailable + citation) ---------------
// A client-facing readiness check for quantum-vulnerable software/firmware update signing. The SBOM records
// build PROVENANCE (present / weak / verified) but NOT the signing ALGORITHM (RSA/ECDSA vs the PQ-recommended
// LMS/XMSS). No signing-algorithm producer is wired, so this reads HONEST-UNAVAILABLE -- never a fabricated
// clean and never a fabricated PQ state -- carrying the NSA/CISA citation that stateful hash-based signatures
// (LMS/XMSS) are recommended for firmware/software signing immediately, ahead of the general 2030/2035 line.
// This builds NO producer; it is the honest-unavailable descriptor + citation only.
export const CODE_SIGNING_PQC_CITATION = {
  source: "NSA CNSA 2.0 / CISA post-quantum guidance",
  recommended: "LMS / XMSS (stateful hash-based signatures)",
  label: "software and firmware signing should adopt quantum-resistant stateful hash-based signatures (LMS/XMSS) immediately, ahead of the general 2030/2035 transition",
} as const;

export type CodeSigningReadiness = {
  state: "unavailable"; // ALWAYS honest-unavailable until a signing-algorithm producer is wired
  available: false;
  reason: string;
  // What IS known (build provenance), read honestly from the recorded SBOM; the signing ALGORITHM is NOT known.
  provenanceObserved: { available: boolean; missing: number; weak: number; verified: number } | null;
  citation: typeof CODE_SIGNING_PQC_CITATION;
};

export async function codeSigningReadiness(orgId: string): Promise<CodeSigningReadiness> {
  // Read the latest recorded SBOM provenance defensively (present/weak/verified) -- what IS known. The signing
  // ALGORITHM (RSA/ECDSA vs LMS/XMSS) is recorded by NO producer, so readiness stays honest-unavailable.
  let provenanceObserved: CodeSigningReadiness["provenanceObserved"] = null;
  try {
    const ev = await prisma.event.findFirst({ where: { orgId, source: SBOM_AGENT }, orderBy: { createdAt: "desc" }, select: { payload: true } });
    const p = (ev?.payload ?? {}) as Record<string, unknown>;
    const sc = (p.supplyChain ?? {}) as Record<string, unknown>;
    const pv = sc.provenance as { available?: boolean; missing?: number; weak?: number; verified?: number } | undefined;
    if (pv && typeof pv === "object") provenanceObserved = { available: !!pv.available, missing: Number(pv.missing ?? 0), weak: Number(pv.weak ?? 0), verified: Number(pv.verified ?? 0) };
  } catch {
    provenanceObserved = null;
  }
  return {
    state: "unavailable",
    available: false,
    reason:
      "no signing-algorithm producer is wired: the SBOM records build provenance (present/weak/verified) but NOT the update-signing algorithm (RSA/ECDSA vs the PQ-recommended LMS/XMSS), so code/firmware signing PQ readiness is honest-unavailable, never a fabricated clean or PQ claim",
    provenanceObserved,
    citation: CODE_SIGNING_PQC_CITATION,
  };
}
