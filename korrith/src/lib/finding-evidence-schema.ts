/*
 * Finding-detail S4 -- structured evidence schema. The typed, JSON-serializable payloads a
 * reader writes into Insight.evidence (S4 stages) and the detail extractors will read (S7).
 *
 * Convention: a discriminated union tagged by `type`, so the S7 dispatcher knows which
 * extractor path applies from the payload alone (no title parsing). Each payload is a
 * SUPERSET of what the S2/S3 text extractors currently parse for that finding type, so
 * nothing displayed today is lost when S7 reads structured evidence instead of text.
 *
 * Honesty: a field the finding does not have is `null`, never invented or omitted-as-guessed;
 * this mirrors the honest-absence the text path already renders. String values carry no
 * em/en dashes.
 */

// vuln (vuln-scan / SCA). Superset of the S2 vulnFacts() text parse
// (cve, package, version, fixedVersion, onKev, epss, reachability) plus cvss and source,
// which the text does not currently surface. epss is the full FIRST.org score, not just the
// probability the text badge shows.
export type VulnEvidence = {
  type: "vuln";
  cve: string; // ScaFinding.id: CVE-xxxx or GHSA-xxxx
  package: string;
  version: string; // the affected range/version
  fixedVersion: string | null; // null when no fix is published (honest; never a fake version)
  cvss: number | null;
  onKev: boolean;
  epss: { probability: number; percentile: number } | null;
  reachability: string | null; // the dependency-usage label, or null when not assessed
  source: "npm-audit" | "trivy";
};

// patch (os-patch). Superset of the S2 patchFacts() text parse (updateCount, osFamily) plus
// the full per-package update list and the total package count. osFamily is the REAL detected
// family or null; the text's "OS" fallback is a display artifact only, never stored as a fact.
export type PatchEvidence = {
  type: "patch";
  osFamily: string | null;
  updateCount: number;
  updates: { name: string; installed: string; fixed: string }[];
  totalOsPackages: number;
};

// cms (cms-scan). One shape per cms finding: core-outdated, component-outdated, or
// component-with-CVEs. Superset of the S2 cmsFacts() parse (name via kind+slug, version,
// latest, cves). A finding with no CVEs carries cves: [] (honest-empty, never invented); the
// evidence carries the FULL CVE list (the text names only the first few). `outdated` is a bonus
// the text does not state as a field.
export type CmsEvidence = {
  type: "cms";
  kind: "core" | "plugin" | "theme";
  slug: string;
  version: string | null; // null when the site does not expose the version
  latest: string | null; // null when the upstream latest could not be read
  outdated: boolean;
  cves: string[];
};

// nuclei (nuclei-scan). One per matched passive template. Superset of the S2 nucleiFacts()
// parse (templateId, name, cve) plus the severity. cve is null when the matched template is not
// a version-fingerprint CVE template (honest; never invented).
export type NucleiEvidence = {
  type: "nuclei";
  templateId: string;
  name: string;
  cve: string | null;
  severity: string;
};

// supplychain (supply-chain / Magecart). One variant per finding shape. Superset of the S2
// supplyFacts() parse: known-bad -> the FULL origin list (text names all bad origins); drift ->
// the FULL added list plus removed (text names only the first four added); missing-sri -> the
// count plus the FULL unique origin list (text names only the first four). Absent lists are
// honest-empty [] (drift with no removals carries removed: []), never invented. The shape
// discriminant means a known-bad finding never carries drift's fields, and vice versa.
export type SupplyChainEvidence =
  | { type: "supplychain"; shape: "known-bad"; origins: string[] }
  | { type: "supplychain"; shape: "drift"; added: string[]; removed: string[] }
  | { type: "supplychain"; shape: "missing-sri"; origins: string[]; missingSriCount: number };

// exposed (site-posture exposed-service). THE FACT-RECOVERY payload: site-posture computes a
// full per-service assessment (product, version, EOL, CVEs with KEV/EPSS, credential posture)
// then discards all of it into a generic one-line finding ("host exposed services: mysql (:3306)").
// This carries that discarded assessment. One finding covers several services, so `services` is an
// array. The S2 exposedFacts() parse only recovers service + port from the text; every other field
// here is a fact the text never surfaced (S8 will un-gate the EOL/CVE steps from it). Honest-null:
// product/version null when not determined, eol null when not assessed, cves [] when none.
export type ExposedEvidence = {
  type: "exposed";
  services: {
    service: string;
    port: number;
    product: string | null;
    version: string | null;
    eol: { eolDate: string | null; latestCycle: string | null } | null;
    cves: { id: string; severity: string; onKev: boolean; epss: { probability: number; percentile: number } | null }[];
    credentialPosture: string | null;
  }[];
};

// The tagged union of all structured evidence payloads (extended one reader per S4 stage).
export type FindingEvidence = VulnEvidence | PatchEvidence | CmsEvidence | NucleiEvidence | SupplyChainEvidence | ExposedEvidence;
