import { CONTROL_MAP } from "@/lib/cyber-detail";
import type { FindingType } from "@/lib/cyber";

/*
 * Control-alignment mapping, computed from real findings. For each framework we
 * read the control references already attached to the finding types (CONTROL_MAP)
 * and split them into failing controls (touched by an open finding) and passing
 * controls (a check of that type was assessed and passed). This is a control
 * alignment view, never a certification, attestation, or audit opinion.
 *
 * Status:
 *   - "Mapped": a control of this framework was directly tested (OWASP ASVS, via
 *     the graded HTTP secure-header rubric).
 *   - "Partial": some control families are touched, but coverage is not a direct
 *     test of the framework.
 *   - "Not in scope": no families touched, or outside an external posture
 *     assessment (PCI DSS, with no cardholder-data environment).
 */

export type FrameworkStatus = "Mapped" | "Partial" | "Not in scope";

export type FailingControl = { ctrl: string; findings: { id: string; title: string }[] };

export type ControlAlignment = {
  framework: string;
  status: FrameworkStatus;
  failingControls: FailingControl[];
  passingControls: string[];
  coverage: string;
};

export type ComplianceInput = {
  // Open findings in scope, with the finding type that carries their controls.
  findings: { id: string; title: string; type: FindingType }[];
  // Check kinds (as finding types) that were assessed and passed (graded A/B with
  // no open finding), these satisfy the controls they map to.
  passedTypes: FindingType[];
  // Whether the scope is (or contains) a commerce client that takes card payments.
  // Drives the PCI DSS readiness lens: PCI is in scope only when this is true.
  commerce?: boolean;
  // Whether the scope is (or contains) a client placing a digital product on the EU
  // market. Drives the CRA readiness assessment: CRA is in scope only when this is true.
  euMarket?: boolean;
  // Whether a machine-readable SBOM (CycloneDX) is available for the scope, used by the
  // CRA readiness to confirm the SBOM inventory duty.
  sbomAvailable?: boolean;
};

// The PCI DSS readiness mapping: which PCI requirement each finding type touches. This is
// a READINESS LENS computed from the same findings, explicitly NOT a PCI certification or
// attestation of compliance; formal PCI work is routed to a qualified assessor.
const PCI_REQ_BY_TYPE: Partial<Record<FindingType, string>> = {
  other: "Req 1 - network security controls (exposed services)",
  host: "Req 1 - network security controls",
  dnssec: "Req 1 - network security controls",
  config: "Req 2 - secure configurations",
  cloud: "Req 1 - network security controls (cloud exposure and access)",
  tls: "Req 4 - encrypt transmission of cardholder data",
  cert: "Req 4 - encrypt transmission of cardholder data",
  dmarc: "Req 5 - protect against malicious software and phishing",
  headers: "Req 6 - develop and maintain secure systems",
  secret: "Req 8 - identify users and authenticate access",
  intrusion: "Req 10 - log and monitor all access",
  backup: "Req 12 - maintain an information security policy",
  // Finding-detail S1: the newly-distinguished types keep (and sharpen) the PCI mapping they previously had
  // under "other", so splitting them out of "other" loses no compliance mapping.
  vuln: "Req 6 - develop and maintain secure systems (patch known vulnerabilities)",
  patch: "Req 6 - develop and maintain secure systems (apply security updates)",
  cms: "Req 6 - develop and maintain secure systems (patch known vulnerabilities)",
  nuclei: "Req 2 - secure configurations (no exposed default or admin surfaces)",
  exposed: "Req 1 - network security controls (exposed services)",
  impersonation: "Req 5 - protect against malicious software and phishing",
  supplychain: "Req 6.4.3 / 11.6.1 - payment page and script integrity",
  ransomware: "Req 12 - incident response and recovery",
};

// The fixed framework set we report, and how each matches the CONTROL_MAP fw
// labels. directTest marks a framework with a directly graded rubric.
const FRAMEWORKS: { name: string; match: (fw: string) => boolean; directTest?: FindingType }[] = [
  { name: "SOC 2", match: (f) => f === "SOC 2" },
  { name: "ISO 27001", match: (f) => f === "ISO 27001" },
  { name: "NIST", match: (f) => f.startsWith("NIST") },
  { name: "CIS Controls", match: (f) => f === "CIS" },
  { name: "OWASP ASVS", match: (f) => f === "OWASP", directTest: "headers" },
  { name: "PCI DSS", match: () => false },
  { name: "CRA (EU CRA)", match: () => false },
];

// The CRA (EU Cyber Resilience Act) readiness mapping: which CRA expectation each finding
// type touches. A READINESS ASSESSMENT computed from the same findings and capabilities,
// explicitly NOT a CRA conformity declaration. Reporting obligations apply from
// 11 Sep 2026 and full conformity from 11 Dec 2027.
const CRA_REQ_BY_TYPE: Partial<Record<FindingType, string>> = {
  other: "Annex I - vulnerability handling (known vulnerabilities and exposed services)",
  config: "Annex I - secure-by-default configuration",
  cloud: "Annex I - secure-by-default configuration (cloud)",
  secret: "Annex I - protection of confidential data (no exposed secrets)",
  tls: "Annex I - protect data in transit",
  cert: "Annex I - protect data in transit",
  headers: "Annex I - secure default behaviour",
  intrusion: "Art 14 - reporting of actively exploited vulnerabilities",
  dnssec: "Annex I - secure-by-default configuration",
  dmarc: "Annex I - protect against malicious software",
  backup: "Annex I - secure update and recovery process",
  // Finding-detail S1: the newly-distinguished technical-vulnerability types keep the CRA vulnerability-
  // handling mapping. Impersonation is an external-threat signal (not a CRA product-security obligation), so
  // it stays unmapped here by design.
  vuln: "Annex I - vulnerability handling (known vulnerabilities)",
  patch: "Annex I - vulnerability handling (security updates)",
  cms: "Annex I - vulnerability handling (known vulnerabilities)",
  nuclei: "Annex I - secure-by-default configuration (no exposed surfaces)",
  exposed: "Annex I - minimise attack surfaces (no unnecessary exposed services)",
  supplychain: "Annex I - vulnerability handling of third-party components",
  ransomware: "Annex I - secure update and recovery process",
};

// The short control code from a CONTROL_MAP entry (e.g. "CC6.6", "A.8.24", "SC-8").
function controlCode(ctrl: string): string {
  return ctrl.split(" - ")[0].trim();
}

export function computeCompliance(input: ComplianceInput): ControlAlignment[] {
  const open = input.findings;
  const passedTypes = [...new Set(input.passedTypes)];
  const assessedTypes = new Set<FindingType>([...passedTypes, ...open.map((f) => f.type)]);
  const commerce = input.commerce === true;
  const euMarket = input.euMarket === true;

  return FRAMEWORKS.map((fw) => {
    // CRA (EU CRA) readiness assessment: in scope only for a client placing a digital
    // product on the EU market. A readiness assessment, NOT a conformity declaration.
    if (fw.name === "CRA (EU CRA)") {
      if (!euMarket) {
        return { framework: "CRA (EU CRA)", status: "Not in scope" as FrameworkStatus, failingControls: [], passingControls: [], coverage: "Not placing a digital product on the EU market, so the CRA is not in scope. A readiness assessment applies only to EU-market products." };
      }
      const failingMap = new Map<string, { id: string; title: string }[]>();
      for (const f of open) {
        const req = CRA_REQ_BY_TYPE[f.type];
        if (!req) continue;
        const list = failingMap.get(req) ?? [];
        if (!list.some((x) => x.id === f.id)) list.push({ id: f.id, title: f.title });
        failingMap.set(req, list);
      }
      const passing = new Set<string>();
      // The SBOM inventory duty: a machine-readable CycloneDX SBOM being available is a
      // passing CRA expectation (the inventory duty is met by an exportable SBOM).
      if (input.sbomAvailable) passing.add("Annex I - software bill of materials (machine-readable, exportable)");
      for (const t of passedTypes) {
        const req = CRA_REQ_BY_TYPE[t];
        if (req && !failingMap.has(req)) passing.add(req);
      }
      const failingControls: FailingControl[] = [...failingMap.entries()].map(([ctrl, findings]) => ({ ctrl, findings }));
      const passingControls = [...passing];
      return {
        framework: "CRA (EU CRA)",
        status: "Partial" as FrameworkStatus,
        failingControls,
        passingControls,
        coverage: `Readiness assessment for an EU-market product: ${failingControls.length} CRA expectation area${failingControls.length === 1 ? "" : "s"} touched by open findings, ${passingControls.length} covered (SBOM ${input.sbomAvailable ? "exportable" : "not confirmed"}). CRA reporting obligations apply from 11 Sep 2026 and full conformity from 11 Dec 2027. A readiness assessment, NOT a CRA conformity declaration; route formal conformity work to a qualified body.`,
      };
    }
    // PCI DSS readiness lens: a separate per-requirement mapping, in scope ONLY for a
    // commerce client (it takes card payments). A non-commerce client reads "Not in scope"
    // honestly. This is a readiness lens, never a certification or attestation.
    if (fw.name === "PCI DSS") {
      if (!commerce) {
        return { framework: "PCI DSS", status: "Not in scope" as FrameworkStatus, failingControls: [], passingControls: [], coverage: "Not a commerce client (no card payments), so PCI DSS is not in scope. A readiness lens applies only to clients that take card payments." };
      }
      const failingMap = new Map<string, { id: string; title: string }[]>();
      for (const f of open) {
        const req = PCI_REQ_BY_TYPE[f.type];
        if (!req) continue;
        const list = failingMap.get(req) ?? [];
        if (!list.some((x) => x.id === f.id)) list.push({ id: f.id, title: f.title });
        failingMap.set(req, list);
      }
      const passing = new Set<string>();
      for (const t of passedTypes) {
        const req = PCI_REQ_BY_TYPE[t];
        if (req && !failingMap.has(req)) passing.add(req);
      }
      const failingControls: FailingControl[] = [...failingMap.entries()].map(([ctrl, findings]) => ({ ctrl, findings }));
      const passingControls = [...passing];
      const touched = failingControls.length + passingControls.length;
      return {
        framework: "PCI DSS",
        status: (touched === 0 ? "Not in scope" : "Partial") as FrameworkStatus,
        failingControls,
        passingControls,
        coverage: touched === 0
          ? "Commerce client, but no findings touched a mapped PCI requirement this assessment. A readiness lens, not a certification or attestation; formal PCI work is routed to a qualified assessor."
          : `Readiness lens for a commerce client: ${failingControls.length} PCI requirement area${failingControls.length === 1 ? "" : "s"} touched by open findings, ${passingControls.length} passing. NOT a PCI certification or attestation of compliance; route formal PCI validation to a qualified assessor.`,
      };
    }
    // Failing controls: control families touched by an open finding.
    const failingMap = new Map<string, { id: string; title: string }[]>();
    for (const f of open) {
      for (const c of CONTROL_MAP[f.type]) {
        if (!fw.match(c.fw)) continue;
        const code = controlCode(c.ctrl);
        const list = failingMap.get(code) ?? [];
        if (!list.some((x) => x.id === f.id)) list.push({ id: f.id, title: f.title });
        failingMap.set(code, list);
      }
    }
    // Passing controls: families a passed check maps to, not already failing.
    const passing = new Set<string>();
    for (const t of passedTypes) {
      for (const c of CONTROL_MAP[t]) {
        if (!fw.match(c.fw)) continue;
        const code = controlCode(c.ctrl);
        if (!failingMap.has(code)) passing.add(code);
      }
    }

    const failingControls: FailingControl[] = [...failingMap.entries()].map(([ctrl, findings]) => ({ ctrl, findings }));
    const passingControls = [...passing];
    const touched = failingControls.length + passingControls.length;

    let status: FrameworkStatus;
    if (fw.name === "PCI DSS" || touched === 0) status = "Not in scope";
    else if (fw.directTest && assessedTypes.has(fw.directTest)) status = "Mapped";
    else status = "Partial";

    let coverage: string;
    if (status === "Not in scope") {
      coverage = fw.name === "PCI DSS" ? "No cardholder-data environment was in scope for this external assessment." : "No control families touched by the current assessment.";
    } else {
      const fc = failingControls.length;
      const pc = passingControls.length;
      coverage = `${fc} control famil${fc === 1 ? "y" : "ies"} failing, ${pc} passing. Control alignment only, not a certification or audit opinion.`;
    }

    return { framework: fw.name, status, failingControls, passingControls, coverage };
  });
}

// The set of check kinds (as finding types) that passed: a graded A/B check whose
// finding type has no open finding in scope. Used to populate passing controls.
export function passedTypesFromChecks(
  checks: { key: string; grade: string }[],
  openTypes: FindingType[]
): FindingType[] {
  const open = new Set(openTypes);
  const KEY_TO_TYPE: Record<string, FindingType> = { headers: "headers", tls: "tls", email: "dmarc", dns: "dnssec", attack: "other" };
  const passed = new Set<FindingType>();
  for (const c of checks) {
    const t = KEY_TO_TYPE[c.key];
    if (!t) continue;
    const g = c.grade.toUpperCase();
    if ((g === "A" || g === "B") && !open.has(t)) passed.add(t);
  }
  return [...passed];
}
