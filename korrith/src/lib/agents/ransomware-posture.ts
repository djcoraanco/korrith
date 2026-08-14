import type { Severity } from "@prisma/client";

import type { ActiveScope } from "@/lib/profile";
import { recordEvent } from "@/lib/events";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { buildExposureGraph } from "@/lib/exposure-graph";
import { hostMalwareState } from "@/lib/agents/host-malware";
import { identityAccessState } from "@/lib/agents/identity-access";
import { proposeRansomwarePlaybook } from "@/lib/agents/ransomware-readiness";
import { vulnCheckProviderFromEnv } from "@/lib/agents/vulncheck";

/*
 * ransomware-posture: a Layer 2 ransomware-RESILIENCE POSTURE lens (assess, not validate). It composes REAL
 * signals already in the platform into two honest reads:
 *   - data-exfiltration-path exposure: a reachable/exposed data store (a "data" node in the exposure graph)
 *     reachable alongside an ingress/egress path. The modern ransomware playbook is exfil-plus-extortion, so
 *     a reachable data store is the exfil target. This asserts an exfil exposure ONLY where a real data node
 *     exists in the graph (grounded in a real finding), never a projected one.
 *   - EDR-killer susceptibility: composed from REAL host signals (endpoint-defence presence via host-malware,
 *     run-as / over-privilege via identity-access). It reads "elevated" only on a REAL adverse signal, and
 *     honest-unavailable where the host endpoint-defence / tamper producer is not wired, never a fabricated
 *     clean.
 *
 * This is DISTINCT from and complementary to the Layer 3 gated ransomware-readiness VALIDATION
 * (ransomware-readiness.ts), which stays propose-only and untouched: the posture ASSESSES the exposure; the
 * gated Layer 3 path PROVES it with benign markers only. Where a real exposure exists, the posture PROPOSES
 * the gated Layer 3 validation (DENIED without an active authorization), it never asserts a breach occurred.
 *
 * ANTI-FUD (load-bearing): the posture is grounded ONLY in real exfil paths and real EDR signals. Honest-
 * empty when nothing real is present (the common, correct state), never a manufactured "you could be
 * ransomwared". SCORE-DISCIPLINE: it is a Layer 2 posture insight, it moves no Layer 1 posture score.
 */

export const RANSOMWARE_POSTURE_AGENT = "ransomware-posture";

const SEV_WEIGHT: Record<Severity, number> = { critical: 100, high: 70, medium: 40, low: 15, info: 5 };

export type ExfilExposure = {
  exposed: boolean; // a real reachable/exposed data store exists (grounded in a data node)
  dataStores: number; // count of real data nodes (exfil targets)
  reachablePath: boolean; // an ingress/egress path (service / surface node) exists alongside
  severity: Severity | null; // the strongest real data-node severity, null when not exposed
  findingIds: string[]; // the real finding ids behind the data nodes
};

export type EdrSusceptibility = {
  // elevated: a REAL adverse signal (malware present, over-privileged run-as). constrained: the host signals
  // are wired and show no adverse signal. unavailable: the host endpoint-defence / tamper producer is not
  // wired (honest-unavailable, never a fabricated clean).
  level: "elevated" | "constrained" | "unavailable";
  signals: string[]; // the real adverse signals composed (empty unless elevated)
};

export type RansomwarePostureResult = {
  status: "exposure" | "clean";
  exfil: ExfilExposure;
  edr: EdrSusceptibility;
  proposesLayer3: boolean; // a real exposure exists, so the gated Layer 3 validation is proposed
  layer3PlanAvailable: boolean; // a concrete gated plan can anchor now (a confirmed_live foothold exists)
  findings: CapabilityFindingInput[];
};

// Compose the data-exfiltration-path exposure from the REAL exposure graph. A "data" node is a genuinely
// reachable/exposed data store (a public bucket, an exposed database/backup/.env, a breach corpus), so its
// presence is the grounded exfil target. Pure read of the built graph; invents no node. Exported (read-only)
// so X2 validated-recovery can compose the ransomware exfil context without triggering a posture run/record.
export async function readExfilExposure(orgId: string, scope: ActiveScope): Promise<ExfilExposure> {
  const graph = await buildExposureGraph(orgId, scope);
  const dataNodes = graph.nodes.filter((n) => n.kind === "data");
  const pathNodes = graph.nodes.filter((n) => n.kind === "service" || n.kind === "surface");
  const exposed = dataNodes.length > 0;
  let severity: Severity | null = null;
  for (const n of dataNodes) {
    if (n.severity && (severity == null || SEV_WEIGHT[n.severity] > SEV_WEIGHT[severity])) severity = n.severity;
  }
  return {
    exposed,
    dataStores: dataNodes.length,
    reachablePath: pathNodes.length > 0,
    severity,
    findingIds: dataNodes.map((n) => n.findingId).filter((id): id is string => id != null),
  };
}

// Compose the EDR-killer susceptibility from REAL host signals. endpoint-defence presence comes from
// host-malware (ClamAV evidence); run-as / over-privilege comes from identity-access. It reads "elevated"
// only on a REAL adverse signal; "unavailable" where neither the host endpoint-defence producer nor the
// identity deep run-as signal is wired (honest-unavailable, never a fabricated clean). Tamper-protection
// itself is only knowable from an enrolled host agent, so a wired-but-unremarkable read is "constrained",
// never a claim that the EDR is unkillable.
async function readEdrSusceptibility(orgId: string): Promise<EdrSusceptibility> {
  const malware = await hostMalwareState(orgId);
  const identity = await identityAccessState(orgId);
  const signals: string[] = [];

  if (malware?.status === "found") signals.push("host malware is present despite the endpoint defence (a real defence-failure signal)");
  const identityWired = identity != null && identity.status !== "unavailable";
  const runAsWired = identityWired && !identity!.unavailableSignals.some((s) => /service-account/i.test(s));
  if (identityWired) {
    if (identity!.serviceAccountSprawl > 0) signals.push("over-privileged service-account run-as is present (eases an endpoint-defence disable)");
    if (identity!.dormantOverPrivileged > 0) signals.push("dormant or over-privileged accounts are present");
  }

  const hostDefenceWired = malware != null && malware.status !== "unavailable";
  const available = hostDefenceWired || runAsWired;
  const level: EdrSusceptibility["level"] = signals.length > 0 ? "elevated" : available ? "constrained" : "unavailable";
  return { level, signals };
}

// The scope's finding entity: the estate's posture is platform-scoped (a client never sees it); a client's
// posture is client-scoped (their own exposure).
function scopeEntity(orgId: string, scope: ActiveScope): { entityType: string; entityId: string } {
  return scope.kind === "client" ? { entityType: "client", entityId: scope.clientId } : { entityType: "platform", entityId: orgId };
}

// The posture finding severity: grounded in the real data-node severity but capped at "high" (a synthesis
// over existing nodes is never a new critical, to avoid double-counting criticality).
function postureSeverity(s: Severity | null): Severity {
  if (s === "critical" || s === "high") return "high";
  if (s === "medium") return "medium";
  return "low";
}

// Assess and record the Layer 2 ransomware-resilience posture for a scope. Honest-empty (no findings) when no
// real exfil path and no elevated EDR signal exist; never a manufactured risk. Records the posture as a
// capability run so the report and compliance read it, and supersedes the prior posture findings so an
// exposure that has been remediated clears.
export async function runRansomwarePosture(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<RansomwarePostureResult> {
  const exfil = await readExfilExposure(orgId, scope);
  const edr = await readEdrSusceptibility(orgId);
  const proposesLayer3 = exfil.exposed || edr.level === "elevated";
  // A concrete gated Layer 3 plan can anchor only on a confirmed_live foothold; the proposal stands either
  // way (it is the gated next step), this just records whether a plan can run now.
  let layer3PlanAvailable = false;
  if (proposesLayer3) {
    try {
      const plan = await proposeRansomwarePlaybook(orgId, scope, { now: opts.now, vulnCheck: vulnCheckProviderFromEnv() });
      layer3PlanAvailable = plan != null;
    } catch {
      layer3PlanAvailable = false;
    }
  }

  const findings: CapabilityFindingInput[] = [];
  const clean = (s: string) => s.replace(/\s*[—–]\s*/g, " - ").replace(/\s{2,}/g, " ").trim();

  if (exfil.exposed) {
    const pathPhrase = exfil.reachablePath ? " alongside a reachable ingress/egress path" : "";
    findings.push({
      title: clean(`Ransomware exfil-path exposure: ${exfil.dataStores} reachable data store${exfil.dataStores === 1 ? "" : "s"} exposed`).slice(0, 200),
      severity: postureSeverity(exfil.severity),
      recommendation: clean(`This is an EXPOSURE, not a breach: ${exfil.dataStores} reachable or exposed data store${exfil.dataStores === 1 ? " is" : "s are"} present${pathPhrase}, which is the exfil-plus-extortion target a ransomware actor needs. Segment the data stores away from any foothold, restrict outbound egress to known destinations, and alert on large internal data reads and on egress to new destinations. Argus PROPOSES the gated, staging-only Layer 3 ransomware-readiness validation to PROVE the exfil path with benign markers only (DENIED without an active authorization; it STOPS at the destructive boundary and never encrypts, exfiltrates or destroys). Maps to NIST SP 800-53 CP-9/CP-10 (backup and recovery), SI-3 (malware protection), SC-7 (boundary/egress), CIS Controls 3 (data protection), 10 (malware defenses) and 11 (data recovery).`),
    });
  }
  if (edr.level === "elevated") {
    findings.push({
      title: clean(`EDR-killer susceptibility: ${edr.signals[0]}`).slice(0, 200),
      severity: "medium",
      recommendation: clean(`Real host signals indicate the endpoint defence could be disabled by a ransomware actor before encryption: ${edr.signals.join("; ")}. Enable endpoint-defence tamper protection, restrict local-admin and run-as privilege, block vulnerable-driver load, and alert on an endpoint-defence service stop. Argus PROPOSES the gated Layer 3 EDR-killability proof (DENIED without an active authorization; benign markers only, never an actual disable). Maps to NIST SP 800-53 SI-3 and SI-4, CIS Control 10.`),
    });
  }

  const status: RansomwarePostureResult["status"] = findings.length > 0 ? "exposure" : "clean";
  const entity = scopeEntity(orgId, scope);
  const ev = await recordEvent({
    orgId,
    source: RANSOMWARE_POSTURE_AGENT,
    type: "ransomware-posture.assessed",
    severity: "info",
    entityType: entity.entityType,
    entityId: entity.entityId,
    payload: {
      status,
      exfil: { exposed: exfil.exposed, dataStores: exfil.dataStores, reachablePath: exfil.reachablePath, severity: exfil.severity },
      edr: { level: edr.level, signals: edr.signals.slice(0, 8) },
      proposesLayer3,
      layer3PlanAvailable,
    },
  });

  await reconcileCapabilityFindings(
    orgId,
    { sourceAgent: RANSOMWARE_POSTURE_AGENT, entityType: entity.entityType, entityId: entity.entityId },
    { scanRan: true, findings, scanEventId: ev.id }
  );

  return { status, exfil, edr, proposesLayer3, layer3PlanAvailable, findings };
}
