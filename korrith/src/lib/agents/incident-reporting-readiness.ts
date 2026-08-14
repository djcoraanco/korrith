import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { buildAssurance } from "@/lib/agents/validated-exposure-assurance";
import { matchKevToFindings } from "@/lib/agents/kev";
import { vulnCheckRansomwareFindingIds, type VulnCheckProvider } from "@/lib/agents/vulncheck";

/*
 * CIRCIA / Executive-Order incident-reporting READINESS lens (incident-reporting-readiness). It COMPOSES
 * Phase 6 (the validated-exposure assurance ledger) and the per-client covered-entity flag to surface,
 * from REAL validated findings, which would implicate a CIRCIA or relevant federal EO reporting
 * obligation and the reporting clock (72h covered-entity incident / 24h ransom payment).
 *
 * HONEST FRAMING (load-bearing): this is a READINESS lens computed from real validated findings. It is
 * NOT a legal determination, NOT legal advice, and NOT an assertion that a reportable incident has
 * occurred. Korrith is not a lawyer; actual reporting decisions route to counsel. It reads honest-unknown
 * until the covered-entity applicability is set, and not-applicable where no obligation is implicated. It
 * never assumes an obligation is satisfied or triggered, and it moves NO posture score.
 *
 * CIRCIA: the CISA Cyber Incident Reporting for Critical Infrastructure Act requires a covered entity to
 * report a covered substantial cyber incident within 72 hours and a ransom payment within 24 hours. The
 * implementing rule is being finalized; this lens reflects the statutory timelines as a readiness aid.
 */

export const INCIDENT_REPORTING_AGENT = "incident-reporting-readiness";

export type ReportingApplicability = "covered-entity" | "not-covered" | "unknown";

export type ReportingObligation = {
  findingId: string;
  title: string;
  framework: "CIRCIA" | "Executive Order";
  obligation: string;
  clockHours: 24 | 72;
  basis: string;
};

export type IncidentReportingReadiness = {
  applicability: ReportingApplicability;
  applicabilityLabel: string;
  validatedCount: number; // real Layer 3-validated findings in scope (the only basis)
  obligations: ReportingObligation[];
  ransomwareImplicated: boolean;
  disclaimer: string;
  empty: boolean;
};

const DISCLAIMER =
  "This is a readiness lens computed from your real validated findings, NOT a legal determination, NOT legal advice, and NOT an assertion that a reportable incident has occurred. Korrith is not a lawyer; route actual reporting decisions to counsel. CIRCIA timelines reflect the statute (the implementing rule is being finalized).";

// The covered-entity applicability for a scope. For a client it is the per-client flag (null = honest-
// unknown until set). For the estate it is honest-unknown (the operator's own covered-entity status is
// not a modeled flag), so the lens never assumes the operator is or is not a covered entity.
async function applicabilityForScope(orgId: string, scope: ActiveScope): Promise<ReportingApplicability> {
  if (scope.kind !== "client") return "unknown";
  const client = await prisma.client.findFirst({ where: { id: scope.clientId, orgId }, select: { coveredEntity: true } });
  if (client?.coveredEntity == null) return "unknown";
  return client.coveredEntity ? "covered-entity" : "not-covered";
}

function applicabilityLabel(a: ReportingApplicability): string {
  if (a === "covered-entity") return "covered entity (critical-infrastructure sector): CIRCIA reporting obligations apply to a confirmed reportable incident";
  if (a === "not-covered") return "not a covered entity: CIRCIA covered-entity reporting is not applicable (Executive-Order obligations may still apply to a federal contractor or agency)";
  return "covered-entity applicability is not set (honest-unknown): set the critical-infrastructure-sector flag to assess CIRCIA applicability";
}

// Compute the incident-reporting readiness for a scope from REAL validated findings. PURE READ: it
// composes the assurance ledger and the KEV ransomware signal, never fabricating an incident. Honest
// states: empty when nothing is validated; not-applicable when the client is not a covered entity;
// honest-unknown until the flag is set. Moves no posture score.
export async function incidentReportingReadiness(orgId: string, scope: ActiveScope, opts: { now?: Date; vulnCheck?: VulnCheckProvider } = {}): Promise<IncidentReportingReadiness> {
  const now = opts.now ?? new Date();
  const applicability = await applicabilityForScope(orgId, scope);

  // The validated ledger (Layer 3-confirmed exposures) is the ONLY basis. append:false so reading the
  // lens records nothing.
  const asr = await buildAssurance(orgId, scope, { append: false, now });
  const validated = asr.ledger.filter((l) => l.validationStatus === "confirmed_live");
  // Ransomware association from the stored CISA KEV catalog (knownRansomwareUse) UNIONED with VulnCheck
  // KEV's broader knownRansomwareCampaignUse attribution (config-gated; empty when VulnCheck is not wired),
  // both grounded by finding. The 24h ransom clock now fires on either attribution.
  const [kev, vulnCheckRansom] = await Promise.all([
    matchKevToFindings(orgId, scope, { now }),
    vulnCheckRansomwareFindingIds(orgId, scope, { now, provider: opts.vulnCheck }),
  ]);
  const ransomwareFindingIds = new Set([...kev.filter((k) => k.knownRansomwareUse).map((k) => k.findingId), ...vulnCheckRansom]);
  const ransomwareImplicated = validated.some((v) => ransomwareFindingIds.has(v.findingId));

  const obligations: ReportingObligation[] = [];
  // Only build obligations when the client is a covered entity or applicability is unknown (framed as a
  // conditional). When the client is explicitly NOT covered, CIRCIA covered-entity obligations are not
  // applicable, but EO obligations may still apply to a federal contractor/agency, framed conditionally.
  for (const v of validated) {
    if (applicability !== "not-covered") {
      obligations.push({
        findingId: v.findingId,
        title: v.title,
        framework: "CIRCIA",
        obligation: applicability === "covered-entity"
          ? "If this validated exposure becomes a confirmed substantial cyber incident, a covered entity reports it to CISA within 72 hours."
          : "If you are a CIRCIA covered entity AND this validated exposure becomes a confirmed substantial cyber incident, it would be reportable to CISA within 72 hours.",
        clockHours: 72,
        basis: `a Layer 3-validated exposure (${v.phaseLabel}); readiness only, not a determination that a reportable incident occurred`,
      });
      if (ransomwareFindingIds.has(v.findingId)) {
        obligations.push({
          findingId: v.findingId,
          title: v.title,
          framework: "CIRCIA",
          obligation: applicability === "covered-entity"
            ? "If a ransom payment is made in connection with this, a covered entity reports the payment to CISA within 24 hours."
            : "If you are a covered entity AND a ransom payment is made in connection with this, the payment would be reportable to CISA within 24 hours.",
          clockHours: 24,
          basis: "the validated finding's CVE has a known ransomware association on the CISA KEV or VulnCheck KEV catalog; readiness only",
        });
      }
    }
    // Executive-Order federal obligations (e.g. EO 14028) for a federal contractor or agency, conditional.
    obligations.push({
      findingId: v.findingId,
      title: v.title,
      framework: "Executive Order",
      obligation: "If you are a federal contractor or agency, federal incident-reporting timelines (e.g. EO 14028 and agency-specific rules) may also apply to a confirmed incident; confirm with your contracting officer and counsel.",
      clockHours: 72,
      basis: "a Layer 3-validated exposure; conditional federal-contractor/agency obligation, readiness only",
    });
  }

  return {
    applicability,
    applicabilityLabel: applicabilityLabel(applicability),
    validatedCount: validated.length,
    obligations,
    ransomwareImplicated,
    disclaimer: DISCLAIMER,
    empty: validated.length === 0,
  };
}

// A cheap, recursion-safe coverage state: the covered-entity applicability and the count of Layer 3-
// validated findings in scope, by a direct query (NOT buildAssurance, which builds the Argus context and
// would recurse through capability coverage). Scope-bound.
export async function incidentReportingCoverage(orgId: string, scope: ActiveScope): Promise<{ state: "live" | "available"; applicability: ReportingApplicability; validated: number }> {
  const applicability = await applicabilityForScope(orgId, scope);
  let validated: number;
  if (scope.kind === "client") {
    const sites = await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } });
    const siteIds = sites.map((s) => s.id);
    validated = await prisma.insight.count({ where: { orgId, validationStatus: "confirmed_live", status: { in: ["open", "acknowledged"] }, OR: [{ entityType: "client", entityId: scope.clientId }, { entityType: "site", entityId: { in: siteIds.length ? siteIds : ["__none__"] } }] } });
  } else {
    validated = await prisma.insight.count({ where: { orgId, validationStatus: "confirmed_live", status: { in: ["open", "acknowledged"] } } });
  }
  return { state: validated > 0 ? "live" : "available", applicability, validated };
}
