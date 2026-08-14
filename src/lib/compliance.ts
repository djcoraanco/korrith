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
];

// The short control code from a CONTROL_MAP entry (e.g. "CC6.6", "A.8.24", "SC-8").
function controlCode(ctrl: string): string {
  return ctrl.split(" - ")[0].trim();
}

export function computeCompliance(input: ComplianceInput): ControlAlignment[] {
  const open = input.findings;
  const passedTypes = [...new Set(input.passedTypes)];
  const assessedTypes = new Set<FindingType>([...passedTypes, ...open.map((f) => f.type)]);

  return FRAMEWORKS.map((fw) => {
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
