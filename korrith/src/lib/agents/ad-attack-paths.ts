import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { insightsForClient } from "@/lib/insights";
import { isSecurityFinding, capabilityOfSource } from "@/lib/cyber";
import { correlateAttackPaths } from "@/lib/exposure-graph";
import { validateAttackPath, type AttackPathInput, type AttackPathResult, ATTACK_PATH_FINDING_SOURCE } from "@/lib/agents/attack-path-validation";
import { hostAgentCapabilityStatesForClient, HOST_AGENT_FRESHNESS_MS } from "@/lib/agents/host-agent";
import type { ActiveScope } from "@/lib/profile";

/*
 * AD attack-path exposure (ad-attack-paths): from the read-only Windows/AD host agent's SIGNED
 * evidence, compute Active Directory privilege-escalation EXPOSURE toward Domain Admin at
 * role / count / metadata level only. This deepens the AD posture reader (ad-posture) with the
 * attack-path lens: kerberoasting / AS-REP exposure, risky Kerberos delegation, DCSync-capable
 * accounts, risky ACLs toward tier-0, reversible-encryption credentials, and tier-0 sprawl.
 *
 * THE LAYER LINE (load-bearing):
 *   - The EXPOSURE assessment is Layer 2, READ-ONLY. It reads the latest fresh signed AD evidence
 *     and names the privilege-escalation paths the configuration EXPOSES. It asserts nothing is
 *     exploited; it moves no score; it persists nothing.
 *   - PROVING a path traversable is Layer 3, GATED, propose-only. Argus PROPOSES a path over the
 *     scope's REAL confirmed AD footholds; the EXISTING attack-path cage (validateAttackPath)
 *     executes it hop-by-hop, each hop individually gated (DENIED without an active authorization),
 *     staging-first and benign-proof-only. A path is never asserted exploited without a validated
 *     hop. This module adds NO offensive primitive: the walk runs entirely through the existing cage.
 *
 * PII discipline: every exposure path carries a technique, a role and a COUNT only, never an account
 * name, a password or a hash (the ingest PII guard already forbids those in the evidence payload, and
 * this analyzer reads counts and technique metadata only).
 *
 * Honest states: not-applicable on the Linux estate (no Active Directory to read); roadmap on a
 * client until a scope-authorized Windows/AD agent is enrolled and posting fresh signed evidence;
 * unavailable when the enrolled agent has gone silent past the freshness window (never a clean bill);
 * live with the computed exposure when fresh signed evidence is present.
 */

export const AD_ATTACK_AGENT = "ad-attack-paths";
const AD_POSTURE_CAPABILITY = "ad-posture";

// At/above this many tier-0 admins (Domain/Enterprise/Schema) is privileged sprawl: a large standing
// tier-0 widens the Domain-Admin target. Mirrors the AD posture reader's threshold.
const AD_TIER0_SPRAWL = 10;

function obj(v: unknown): Record<string, unknown> | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}
function num(v: unknown): number {
  return typeof v === "number" && Number.isFinite(v) ? v : 0;
}

// The AD privilege-escalation techniques this lens names, each grounded in a real evidence count.
export type ADExposureTechnique =
  | "dcsync"
  | "unconstrained-delegation"
  | "risky-acl"
  | "kerberoasting"
  | "asrep-roasting"
  | "reversible-encryption"
  | "tier0-sprawl";

// One computed exposure path. `count` is the evidence count behind it (role/count/metadata only);
// `towardDomainAdmin` is true when the technique is a structural path toward tier-0 (Domain Admin),
// not merely a credential-cracking foothold. Never an account name, password or hash.
export type ADExposurePath = {
  technique: ADExposureTechnique;
  title: string;
  severity: Severity;
  count: number;
  towardDomainAdmin: boolean;
  reason: string;
};

export type ADAttackExposure = {
  state: "live" | "unavailable" | "not-applicable" | "roadmap";
  host: string | null;
  paths: ADExposurePath[];
  domainAdminPaths: number;
  note: string;
};

// Compute the AD privilege-escalation exposure paths from a single signed AD-posture evidence
// payload. Pure and deterministic, counts and technique metadata only (no name, password or hash).
// EXPOSURE only: it says the configuration EXPOSES a path, never that a path was exploited.
export function adExposurePathsFromEvidence(payload: unknown): ADExposurePath[] {
  const p = obj(payload) ?? {};
  const out: ADExposurePath[] = [];

  // DCSync-capable accounts: replication rights (DS-Replication-Get-Changes / -All) let a foothold
  // pull every domain credential hash, which is equivalent to Domain Admin. A direct path to tier-0.
  const dcsync = num(p.dcsyncCapableCount);
  if (dcsync > 0) out.push({ technique: "dcsync", title: `${dcsync} DCSync-capable account${dcsync === 1 ? "" : "s"} (directory replication rights)`, severity: "high", count: dcsync, towardDomainAdmin: true, reason: "an account with directory-replication rights can DCSync every domain credential hash, which is equivalent to Domain Admin; this is a direct exposure toward tier-0" });

  // Unconstrained Kerberos delegation: a foothold on such a host can impersonate any authenticating
  // user, including a Domain Admin. A direct path to tier-0.
  const unconstrained = num(p.unconstrainedDelegationCount);
  if (unconstrained > 0) out.push({ technique: "unconstrained-delegation", title: `${unconstrained} account${unconstrained === 1 ? "" : "s"} with unconstrained Kerberos delegation (risky delegation)`, severity: "high", count: unconstrained, towardDomainAdmin: true, reason: "unconstrained delegation lets a foothold impersonate any user who authenticates to it, including a domain admin; this exposes a path toward tier-0" });

  // Risky ACLs: non-tier-0 principals holding dangerous rights (GenericAll / WriteDACL / etc.) over a
  // tier-0 object can escalate to Domain Admin. A direct path to tier-0.
  const riskyAcl = num(p.riskyAclPrincipalCount);
  if (riskyAcl > 0) out.push({ technique: "risky-acl", title: `${riskyAcl} principal${riskyAcl === 1 ? "" : "s"} with a risky ACL toward a tier-0 object`, severity: "high", count: riskyAcl, towardDomainAdmin: true, reason: "a non-tier-0 principal holding dangerous rights (GenericAll / WriteDACL) over a tier-0 object can take it over; this exposes a path toward Domain Admin" });

  // Reversible-encryption credentials: effectively plaintext-recoverable. If the affected account is
  // privileged, recovery is a tier-0 credential, so this is a credential-exposure foothold.
  const reversible = num(p.reversibleEncryptionCount);
  if (reversible > 0) out.push({ technique: "reversible-encryption", title: `${reversible} account${reversible === 1 ? "" : "s"} storing passwords with reversible encryption`, severity: "high", count: reversible, towardDomainAdmin: false, reason: "a reversible-encryption password is effectively plaintext-recoverable; if the affected account is privileged this exposes a tier-0 credential, but recovery is a foothold, not a confirmed path" });

  // Kerberoasting: privileged-eligible accounts with a service principal name can be cracked offline.
  // A credential-cracking foothold, not a confirmed path (it depends on a weak password).
  const kerb = num(p.kerberoastableCount);
  if (kerb > 0) out.push({ technique: "kerberoasting", title: `${kerb} kerberoastable account${kerb === 1 ? "" : "s"} (service principal name set)`, severity: "medium", count: kerb, towardDomainAdmin: false, reason: "a kerberoastable account's ticket can be cracked offline; if the account is privileged this exposes a tier-0 credential, but it depends on a crackable password, so it is a foothold not a confirmed path" });

  // AS-REP roasting: accounts without Kerberos pre-authentication can have an AS-REP cracked offline.
  // A credential-cracking foothold, not a confirmed path.
  const asrep = num(p.asrepRoastableCount);
  if (asrep > 0) out.push({ technique: "asrep-roasting", title: `${asrep} AS-REP-roastable account${asrep === 1 ? "" : "s"} (Kerberos pre-authentication not required)`, severity: "medium", count: asrep, towardDomainAdmin: false, reason: "an account without Kerberos pre-authentication exposes an AS-REP that can be cracked offline; a credential-cracking foothold, not a confirmed path" });

  // Tier-0 sprawl: a large standing Domain/Enterprise/Schema Admin membership is a wider tier-0
  // target (more accounts whose compromise is Domain Admin).
  const roles = obj(p.privilegedRoles);
  const tier0 = num(roles?.["domain-admins"]) + num(roles?.["enterprise-admins"]) + num(roles?.["schema-admins"]);
  if (tier0 >= AD_TIER0_SPRAWL) out.push({ technique: "tier0-sprawl", title: `${tier0} tier-0 admins (Domain / Enterprise / Schema) is privileged sprawl`, severity: "high", count: tier0, towardDomainAdmin: true, reason: "a large standing tier-0 membership widens the Domain-Admin target surface; every one of these accounts is a Domain-Admin-equivalent foothold if compromised" });

  return out;
}

// The AD attack-path EXPOSURE for a scope (Layer 2, read-only). Reads the latest FRESH signed
// AD-posture evidence and computes the privilege-escalation paths it exposes. Honest states:
// not-applicable on the Linux estate, roadmap until a Windows/AD agent is enrolled, unavailable when
// the enrolled agent has gone silent (never a clean bill), live with the computed exposure otherwise.
// Persists nothing and moves no score. Client-boundary safe (reads only this client's own evidence).
export async function adAttackPathExposure(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<ADAttackExposure> {
  const now = opts.now ?? new Date();
  if (scope.kind === "estate") {
    return { state: "not-applicable", host: null, paths: [], domainAdminPaths: 0, note: "the estate runs on Linux, so there is no Active Directory to analyse; this is a client capability (enrolled Windows/AD agent: roadmap)" };
  }
  // Mirror the host-agent coverage flip: the lens is live only when an enrolled, scope-authorized
  // agent has posted fresh AD evidence under a current authorization.
  const caps = await hostAgentCapabilityStatesForClient(orgId, scope.clientId, now);
  const ad = caps.get(AD_POSTURE_CAPABILITY);
  if (!ad) return { state: "roadmap", host: null, paths: [], domainAdminPaths: 0, note: "no Windows/AD agent is enrolled for this client; AD attack-path exposure is roadmap until a scope-authorized agent posts fresh signed evidence" };
  if (ad.state === "unavailable") return { state: "unavailable", host: ad.host, paths: [], domainAdminPaths: 0, note: ad.note };

  const since = new Date(now.getTime() - HOST_AGENT_FRESHNESS_MS);
  const ev = await prisma.hostAgentEvidence.findFirst({
    where: { orgId, clientId: scope.clientId, capability: AD_POSTURE_CAPABILITY, issuedAt: { gte: since } },
    orderBy: { issuedAt: "desc" },
    select: { host: true, payload: true },
  });
  if (!ev) return { state: "unavailable", host: ad.host, paths: [], domainAdminPaths: 0, note: "the AD agent is enrolled but no fresh signed AD evidence is available; no clean bill implied" };

  const paths = adExposurePathsFromEvidence(ev.payload);
  const domainAdminPaths = paths.filter((x) => x.towardDomainAdmin).length;
  const note = paths.length
    ? `live: ${paths.length} AD privilege-escalation exposure path${paths.length === 1 ? "" : "s"} from signed evidence (${domainAdminPaths} toward Domain Admin), at role/count/metadata only. A Layer 2 ASSESSMENT, not a claim of exploitation; proving a path is gated Layer 3, propose-only. Moves no score`
    : "live: fresh signed AD evidence read; no privilege-escalation exposure path computed (no risky delegation, DCSync, roastable, reversible-encryption, risky ACL or tier-0 sprawl)";
  return { state: "live", host: ev.host, paths, domainAdminPaths, note };
}

// ---- Layer 3: propose-only over CONFIRMED footholds, executed only by the gated cage -------------

type ScopeFinding = { id: string; title: string; recommendation: string | null; severity: Severity; sourceAgent: string; entityType: string; validationStatus: string | null };

async function scopeFindings(orgId: string, scope: ActiveScope): Promise<ScopeFinding[]> {
  if (scope.kind === "client") {
    const sites = await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } });
    const rows = await insightsForClient(orgId, scope.clientId, sites.map((s) => s.id));
    return rows.map((f) => ({ id: f.id, title: f.title, recommendation: f.recommendation, severity: f.severity, sourceAgent: f.sourceAgent, entityType: f.entityType, validationStatus: f.validationStatus }));
  }
  return prisma.insight.findMany({ where: { orgId, status: { in: ["open", "acknowledged"] } }, select: { id: true, title: true, recommendation: true, severity: true, sourceAgent: true, entityType: true, validationStatus: true } });
}

// Is this an AD privilege-escalation foothold (a node worth proving a path through)? An ad-posture
// finding whose language names a privilege-escalation technique toward Domain Admin. Stale-account
// and weak-password-policy AD findings are real posture items but not attack-graph footholds, so they
// are excluded. The technique terms are emitted verbatim by the AD posture reader, so this is grounded.
const AD_PRIVESC_RE = /dcsync|kerberoastable|as-?rep[\s-]?roast|unconstrained kerberos delegation|reversible encryption|risky (kerberos )?delegation|risky acl|privileged-account sprawl/i;
export function isADPrivEscFinding(f: { title: string; recommendation?: string | null; sourceAgent: string }): boolean {
  if (capabilityOfSource(f.sourceAgent) !== AD_POSTURE_CAPABILITY) return false;
  return AD_PRIVESC_RE.test(`${f.title} ${f.recommendation ?? ""}`);
}

export type ADPathCandidate = { id: string; title: string; findingIds: string[]; endTitle: string; severity: Severity; reason: string };

// The AD attack paths worth a gated validation, from the scope's REAL CONFIRMED findings: a path
// (from correlateAttackPaths) that includes at least one AD privilege-escalation hop (e.g. a reachable
// service into an unconstrained-delegation foothold toward Domain Admin). PROPOSE-ONLY: it correlates
// and ranks; it probes nothing, calls no gate, and changes no status. Only the gated cage attempts.
export async function adPathsWorthValidating(orgId: string, scope: ActiveScope, limit = 4): Promise<ADPathCandidate[]> {
  const findings = await scopeFindings(orgId, scope);
  // Only CONFIRMED exposures are real footholds the cage will chain (it re-checks this per hop).
  const confirmed = findings.filter((f) => isSecurityFinding(f) && f.validationStatus === "confirmed_live" && f.sourceAgent !== ATTACK_PATH_FINDING_SOURCE);
  const adIds = new Set(confirmed.filter((f) => isADPrivEscFinding(f)).map((f) => f.id));
  if (adIds.size === 0) return [];
  const { paths } = correlateAttackPaths(confirmed);
  return paths
    .filter((p) => p.findingIds.some((id) => adIds.has(id)))
    .slice(0, limit)
    .map((p) => ({ id: p.id, title: p.title, findingIds: p.findingIds, endTitle: confirmed.find((f) => f.id === p.findingIds[p.findingIds.length - 1])?.title ?? "the end target", severity: p.severity, reason: "an Active Directory privilege-escalation path (a reachable foothold chaining into an AD priv-esc exposure toward Domain Admin) over the client's own confirmed findings; propose a gated, hop-by-hop, benign validation (each hop individually gated; proven traversable only when every hop validates, never asserted exploited without a validated hop)" }));
}

// Validate ONE AD attack path through the EXISTING gated attack-path cage. This adds no new offensive
// primitive: it delegates straight to validateAttackPath, which walks the hops, each individually gated
// (testType attack-path-validation, then the underlying reachability/credential validator gates AGAIN),
// kill-switch re-checked between hops, lockout-aware and fingerprint-only on a credential hop,
// benign-proof-only, stopping at the scope boundary. Confirmed-traversable ONLY when every hop validated.
export async function validateADAttackPath(orgId: string, input: AttackPathInput): Promise<AttackPathResult> {
  return validateAttackPath(orgId, input);
}

// A cheap coverage state for the control surface: the AD attack-path exposure for the scope plus how
// many paths are proposable for a gated validation (over confirmed findings). No network, no probe,
// no status change. Scope-bound.
export async function adAttackCoverage(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<{
  state: "live" | "available" | "unavailable" | "not-applicable" | "roadmap";
  exposurePaths: number;
  domainAdminPaths: number;
  candidates: number;
  note: string;
}> {
  const exposure = await adAttackPathExposure(orgId, scope, opts);
  if (exposure.state !== "live") return { state: exposure.state, exposurePaths: 0, domainAdminPaths: 0, candidates: 0, note: exposure.note };
  const candidates = (await adPathsWorthValidating(orgId, scope, 12)).length;
  return { state: "live", exposurePaths: exposure.paths.length, domainAdminPaths: exposure.domainAdminPaths, candidates, note: exposure.note };
}
