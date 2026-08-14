import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { circulatingPatterns, fleetImmunityForScope, signatureKey, type InoculationSignature } from "@/lib/agents/fleet-immunity";
import { detectionCoverageForScope, type DetectionCoverageRow } from "@/lib/agents/control-detection-validation";

/*
 * Phase 4.3 -- the DETECTION-ENGINEERING LOOP. A validated finding / attack pattern (composing the 3.x
 * adversary work + the 4.1 fleet class patterns + the purple-team emulation catalog) -> an AUTHORED detection
 * (a concrete rule/signature/query) that would catch that attack in future. Closes the find -> detect loop.
 *
 * INERT AUTHORING (load-bearing): authoring PRODUCES a detection artifact and does NOTHING ELSE. It deploys to
 * no SIEM/EDR, calls the governor (canRunActiveTest) NOT AT ALL, writes no active test, takes no action. Every
 * authored detection carries `deployed: false`. Any future push of a detection would be a separate,
 * governor-and-operate-gated, propose-only action -- never autonomous. The ONLY active step in the wider loop
 * is the re-validation (a gated re-emulation via the EXISTING control-detection-validation), which is not
 * performed here; this module composes its already-recorded outcome.
 *
 * GROUNDED, HONEST COVERAGE: a detection covers EXACTLY the class/technique it is authored for (a deterministic
 * per-class/per-technique rule, never an LLM free-generation that could overclaim). It is a PROPOSAL --
 * "authored, not yet proven to catch" -- until a real re-validation shows the technique now detected. Never a
 * fabricated "you're now protected". Honest-empty where there is no validated pattern to build from.
 *
 * THE 4.5 INVARIANT applies to coverage: a detection may not claim more than its evidence supports. "authored"
 * is a proposal (unproven); "proven-to-catch" REQUIRES a real detected re-validation (proven evidence). A
 * detection claiming proven-to-catch without that evidence is an over-claim, caught by
 * detectionCoverageViolations (the coverage analog of the amplification invariant).
 *
 * NON-REVERSIBLE FLEET BOUNDARY (composing 4.1): a fleet detection is authored from the ABSTRACT class
 * signature ONLY (an impersonation technique, a breach source type), never from a re-identifiable single-client
 * specific -- so it is ownerless and its source client cannot be derived. Fleet detections only exist for a
 * circulating (>= K distinct clients) pattern, inheriting the k-anonymity boundary.
 * SCORE-SAFE: pure composition/assessment; it moves no posture score.
 */

// The status of a detection's coverage claim, from weakest to strongest evidence:
//   authored        - a rule was authored (a PROPOSAL) but not proven to catch (an external/fleet pattern with
//                     no telemetry re-validation loop, or a technique not yet re-checked).
//   gap-open        - the technique was emulated and a real telemetry check found it NOT detected (an open gap
//                     the authored rule is proposed to close).
//   proven-to-catch - a real gated re-validation observed the technique now DETECTED (proven evidence).
export type DetectionStatus = "authored" | "gap-open" | "proven-to-catch";

export type DetectionKind = "fleet-pattern" | "attack-technique";

// One authored detection artifact -- a concrete, portable rule. Ownerless (no client identity) for fleet
// detections. INERT: deployed is ALWAYS false (authoring deploys nothing).
export type AuthoredDetection = {
  key: string; // deterministic id, derived from the class/technique only (no client specifics)
  kind: DetectionKind;
  title: string;
  patternClass: string; // the ABSTRACT class this detects (technique enum / exposure+source / ATT&CK id)
  mitre: string | null; // an ATT&CK technique id where one genuinely applies
  logsource: string; // the data source the rule reads
  detection: string; // the grounded detection condition (human-readable)
  ruleText: string; // a portable Sigma-style rule serialization of the above
  coverage: string; // GROUNDED: exactly what it detects -- the class/technique, never "you're protected"
  status: DetectionStatus;
  provenEvidence: boolean; // true ONLY when a real detected re-validation stands under proven-to-catch
  provenance: "fleet-pattern" | "purple-team";
  groundedFrom: string; // the pattern key / technique id it derives from (never a client specific)
  deployed: false; // INERT: authoring deploys nothing, ever
};

const sigmaText = (title: string, mitre: string | null, logsource: string, condition: string): string =>
  ["title: " + title, "status: experimental", "tags:", mitre ? `  - attack.${mitre.toLowerCase()}` : "  - attack.defense", "logsource:", `  category: ${logsource}`, "detection:", "  selection:", `    condition: ${condition}`, "  condition: selection", "# authored proposal -- not deployed; proven-to-catch only after a real re-validation"].join("\n");

// Author a detection from a 4.1 fleet CLASS pattern. NON-REVERSIBLE: it accepts ONLY the abstract signature;
// there is no parameter through which a client id/domain/secret could enter, so the artifact is ownerless.
export function authorFleetPatternDetection(sig: InoculationSignature): AuthoredDetection {
  const key = `detect:${signatureKey(sig)}`;
  if (sig.kind === "impersonation-template") {
    const logsource = "dns";
    const detection = `a newly registered or resolving domain matching the ${sig.technique} lookalike shape of a protected brand`;
    return { key, kind: "fleet-pattern", title: `Detect ${sig.technique} lookalike domain registrations`, patternClass: `impersonation-template:${sig.technique}`, mitre: null, logsource, detection, ruleText: sigmaText(`Detect ${sig.technique} lookalike domain registrations`, null, logsource, `domain_matches_${sig.technique}_lookalike_shape`), coverage: `Detects the ${sig.technique} lookalike-domain class (a registration/DNS-shape signature), not any specific domain.`, status: "authored", provenEvidence: false, provenance: "fleet-pattern", groundedFrom: signatureKey(sig), deployed: false };
  }
  if (sig.kind === "breach-source") {
    const logsource = "authentication";
    const detection = `an authentication using a credential whose fingerprint matches a known ${sig.sourceType} ${sig.exposureType} corpus`;
    return { key, kind: "fleet-pattern", title: `Detect use of ${sig.sourceType} ${sig.exposureType} exposed credentials`, patternClass: `breach-source:${sig.exposureType}:${sig.sourceType}`, mitre: "T1078", logsource, detection, ruleText: sigmaText(`Detect use of ${sig.sourceType} ${sig.exposureType} exposed credentials`, "T1078", logsource, `auth_credential_fingerprint_in_${sig.sourceType}_${sig.exposureType}_corpus`), coverage: `Detects the ${sig.sourceType} ${sig.exposureType} credential-exposure class (a fingerprint-match signature), not any specific credential.`, status: "authored", provenEvidence: false, provenance: "fleet-pattern", groundedFrom: `${sig.exposureType}:${sig.sourceType}`, deployed: false };
  }
  // The two new Stage-1 fleet kinds (cve-signature, attack-path-shape) are NOT authored into detections in this
  // stage -- the call sites below filter to the v1 kinds, so this is unreachable. Defensive exhaustiveness.
  throw new Error(`authorFleetPatternDetection: unsupported fleet pattern kind '${sig.kind}'`);
}

// The v1 fleet kinds detection-engineering authors detections for. The two new kinds (cve-signature,
// attack-path-shape) circulate but are NOT surfaced into detections in Stage 1 (Stage 2 decides that).
function isAuthorableFleetKind(sig: InoculationSignature): boolean {
  return sig.kind === "impersonation-template" || sig.kind === "breach-source";
}

const logsourceForTactic = (tactic: string): string =>
  /credential/i.test(tactic) ? "authentication" : /initial access/i.test(tactic) ? "webserver" : /lateral/i.test(tactic) ? "network" : "application";

// Author a detection from a purple-team emulated ATT&CK technique + its recorded detection outcome. Grounded in
// the technique catalog's detectionGap. The status reflects the REAL, already-recorded telemetry outcome:
// proven-to-catch ONLY on a real "detected"; gap-open on a real "not-detected"; authored otherwise.
export function authorTechniqueDetection(row: DetectionCoverageRow): AuthoredDetection {
  const logsource = logsourceForTactic(row.tactic);
  const detection = `activity consistent with ${row.name} (${row.techniqueId}); ${row.detectionGap}`;
  const proven = row.outcome === "detected";
  const status: DetectionStatus = proven ? "proven-to-catch" : row.outcome === "not-detected" ? "gap-open" : "authored";
  return { key: `detect:technique:${row.techniqueId}`, kind: "attack-technique", title: `Detect ${row.name} (${row.techniqueId})`, patternClass: row.techniqueId, mitre: row.techniqueId, logsource, detection, ruleText: sigmaText(`Detect ${row.name} (${row.techniqueId})`, row.techniqueId, logsource, `activity_matches_${row.techniqueId}`), coverage: `Detects ${row.name} (${row.techniqueId}) activity per the emulated technique's detection gap.`, status, provenEvidence: proven, provenance: "purple-team", groundedFrom: row.techniqueId, deployed: false };
}

export type DetectionCoverageSummary = { authored: number; gapOpen: number; provenToCatch: number };

export type DetectionEngineeringView = {
  scope: "estate" | "client";
  empty: boolean;
  detections: AuthoredDetection[];
  coverage: DetectionCoverageSummary;
};

const summarize = (ds: AuthoredDetection[]): DetectionCoverageSummary => ({
  authored: ds.filter((d) => d.status === "authored").length,
  gapOpen: ds.filter((d) => d.status === "gap-open").length,
  provenToCatch: ds.filter((d) => d.status === "proven-to-catch").length,
});

// The detection-engineering view for a scope. ESTATE = fleet-available detections (one per circulating,
// ownerless class pattern) + the purple-team technique detections with their real coverage status. CLIENT =
// "your fleet-derived authored detections": one per circulating pattern this client MATCHES (abstract class
// only; purple-team is operator-only, so a client carries none of it). Inert + grounded; no score.
export async function detectionEngineeringForScope(orgId: string, scope: ActiveScope): Promise<DetectionEngineeringView> {
  if (scope.kind === "estate") {
    const [patterns, coverage] = await Promise.all([circulatingPatterns(orgId), detectionCoverageForScope(orgId, scope)]);
    const fleet = patterns.filter((p) => isAuthorableFleetKind(p.signature)).map((p) => authorFleetPatternDetection(p.signature));
    const technique = coverage.rows.map((r) => authorTechniqueDetection(r));
    const detections = [...fleet, ...technique].sort((a, b) => a.title.localeCompare(b.title));
    return { scope: "estate", empty: detections.length === 0, detections, coverage: summarize(detections) };
  }
  // CLIENT: author a detection only for the circulating fleet patterns this client matches (grounded in the
  // client's own match); the detection itself is the ownerless abstract class. No purple-team, no other
  // client's data.
  const fleet = await fleetImmunityForScope(orgId, scope);
  const detections = fleet.protections.filter((p) => p.matched && isAuthorableFleetKind(p.pattern.signature)).map((p) => authorFleetPatternDetection(p.pattern.signature)).sort((a, b) => a.title.localeCompare(b.title));
  return { scope: "client", empty: detections.length === 0, detections, coverage: summarize(detections) };
}

// The COVERAGE INVARIANT (the 4.5 analog for detections): a detection may not claim more coverage than its
// evidence supports. "proven-to-catch" is a proven-tier claim -- it REQUIRES a real detected re-validation
// (provenEvidence). Returns one violation per over-claimed detection; empty when every claim is evidence-bound.
export function detectionCoverageViolations(detections: AuthoredDetection[]): string[] {
  const out: string[] = [];
  for (const d of detections) {
    if (d.status === "proven-to-catch" && d.provenEvidence !== true) out.push(`over-claimed coverage: "${d.title}" claims proven-to-catch without a real detected re-validation`);
    if (d.deployed !== false) out.push(`inert-authoring violated: "${d.title}" is marked deployed (authoring must deploy nothing)`);
  }
  return out;
}
