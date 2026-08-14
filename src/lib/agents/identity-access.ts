import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { recordEvent } from "@/lib/events";

/*
 * identity-access: a Layer 2 capability that assesses identity and access posture
 * and surfaces compromise indicators, a sibling of vuln-scan / sast / config-posture
 * (estate-own data, host-internal).
 *
 * Profile-agnostic by construction. The agent reads from an IdentityStore, an
 * adapter over the TARGET's own auth store. The estate is simply the first target:
 * its store reads the operator org's own User records (the auth store of this very
 * platform), which are connected today. A client's identity data is host-internal,
 * so a client target's store is the client host agent feed, which is not built yet;
 * until that host connects the catalog and panels show the honest roadmap state.
 * The moment a client store is provided, the IDENTICAL runIdentityAccess path lights
 * the capability up for that client with zero rework, and the findings record scoped
 * to that client (so the client sees them live) rather than to the estate.
 *
 * PII minimization (hard rule). Privileged accounts are inventoried at ROLE and
 * COUNT level only. Opaque internal account ids are read solely to diff the
 * privileged set against the stored baseline for new-admin detection; they are never
 * personal data and never leave the agent (no id, name or email appears in any
 * finding, panel, report, event payload or log). End-user accounts are reported only
 * as aggregate counts and anomalies, never individually.
 *
 * Findings discipline. identity-access owns identity and access findings only (MFA
 * not enforced for admins, a new or newly elevated admin, a privileged-account count
 * anomaly, a FIM mass-change, a FIM source not wired). It never duplicates
 * secret-scan or SAST findings.
 */

export const IDENTITY_ACCESS_AGENT = "identity-access";

// The privileged role set this agent treats as admin/privileged in the auth store.
const PRIVILEGED_ROLES = ["owner", "admin"] as const;
// An end-user creation rate at or above this in 24h is reported as an anomaly
// (aggregate only, never the accounts themselves).
const END_USER_SPIKE_24H = 5;

// A point-in-time, PII-free snapshot of a target's identity and access posture. The
// only ids here are opaque privileged-account ids used internally for the baseline
// diff; they are never surfaced and are not personal data.
export type IdentitySnapshot = {
  // Privileged accounts at role + count level only.
  privilegedRoles: { role: string; count: number }[];
  privilegedCount: number;
  // Opaque privileged-account ids, internal-only, for new-admin baseline diffing.
  privilegedIds: string[];
  // MFA posture for privileged accounts. mfaSupported is whether the auth store can
  // express MFA enforcement at all; mfaEnforcedForPrivileged is whether it is on.
  mfaSupported: boolean;
  mfaEnforcedForPrivileged: boolean;
  // End-user (non-privileged) accounts, aggregate only.
  endUserCount: number;
  endUserNew24h: number;
  // A real file-integrity signal source, or null when none is wired (an honest
  // unwired hook, never a clean bill). changes24h is the count of changed files.
  fim: { source: string; changes24h: number } | null;
};

// The adapter over a target's auth store. The estate store reads this platform's own
// User records; a client store (the client host agent feed) plugs in identically.
export type IdentityStore = () => Promise<IdentitySnapshot>;

// Where a run's findings and state are recorded. The estate records platform-scoped
// (entityType "platform", entityId orgId), estate-only by construction. A client
// target records client-scoped so the client sees them live the moment its host
// connects. Today only the estate target is wired.
export type IdentityTarget =
  | { kind: "estate"; orgId: string }
  | { kind: "client"; orgId: string; clientId: string };

function recordScope(target: IdentityTarget): { entityType: string; entityId: string } {
  return target.kind === "estate"
    ? { entityType: "platform", entityId: target.orgId }
    : { entityType: "client", entityId: target.clientId };
}

// The estate identity store: the operator org's OWN auth records, read at role/count
// level. Selects ids and roles only, never name or email, so no end-user PII is ever
// loaded. This is the connected-today target; a client store mirrors this shape.
export function estateIdentityStore(orgId: string): IdentityStore {
  return async () => {
    const dayAgo = new Date(Date.now() - 24 * 3600_000);
    const [privileged, endUserCount, endUserNew24h] = await Promise.all([
      // ids + roles only (no name, no email): the only ids read are privileged and
      // stay internal to the baseline diff.
      prisma.user.findMany({ where: { orgId, role: { in: [...PRIVILEGED_ROLES] } }, select: { id: true, role: true } }),
      prisma.user.count({ where: { orgId, role: "member" } }),
      prisma.user.count({ where: { orgId, role: "member", createdAt: { gte: dayAgo } } }),
    ]);
    const byRole = new Map<string, number>();
    for (const u of privileged) byRole.set(u.role, (byRole.get(u.role) ?? 0) + 1);
    return {
      privilegedRoles: [...byRole.entries()].map(([role, count]) => ({ role, count })).sort((a, b) => a.role.localeCompare(b.role)),
      privilegedCount: privileged.length,
      privilegedIds: privileged.map((u) => u.id),
      // The auth store has no MFA enforcement column, so MFA is not tracked and is
      // honestly not enforced. We never imply it is on.
      mfaSupported: false,
      mfaEnforcedForPrivileged: false,
      endUserCount,
      endUserNew24h,
      // No file-integrity source (auditd, a checksum baseline or a host feed) is
      // wired into the platform, so this is an honest unwired hook, never a clean bill.
      fim: null,
    };
  };
}

export type IdentityFinding = { title: string; severity: Severity; recommendation: string };

export type NewAdminState = "none" | "detected" | "baseline";
export type FimState = "unwired" | "clean" | "change-detected";
export type IdentityStatus = "found" | "clean" | "unavailable";

export type IdentityResult = {
  status: IdentityStatus;
  findings: IdentityFinding[];
  snapshot: IdentitySnapshot | null;
  newAdmin: { state: NewAdminState; count: number };
  fimState: FimState;
};

// The prior privileged-id baseline for a target, read from the last recorded
// identity-access scan. Opaque ids, internal-only.
async function priorBaseline(orgId: string, scope: { entityType: string; entityId: string }): Promise<string[] | null> {
  const ev = await prisma.event.findFirst({
    where: { orgId, source: IDENTITY_ACCESS_AGENT, type: "identity.scanned", entityType: scope.entityType, entityId: scope.entityId },
    orderBy: { createdAt: "desc" },
    select: { payload: true },
  });
  if (!ev) return null;
  const p = (ev.payload ?? {}) as Record<string, unknown>;
  return Array.isArray(p.privilegedIds) ? (p.privilegedIds as unknown[]).map(String) : null;
}

// Build the identity findings from a snapshot and the prior baseline. Pure and
// exported so the discipline (PII-free, honest states, no duplication of other
// agents) is tested directly.
export function identityFindings(
  snap: IdentitySnapshot,
  priorPrivilegedIds: string[] | null
): { findings: IdentityFinding[]; newAdmin: { state: NewAdminState; count: number }; fimState: FimState } {
  const findings: IdentityFinding[] = [];

  // 1) MFA posture. Never imply MFA is on: if it is not enforced (or the store cannot
  // express it), that is an honest finding.
  if (!snap.mfaEnforcedForPrivileged) {
    findings.push({
      title: `MFA not enforced for privileged accounts (${snap.privilegedCount} privileged)`,
      severity: "medium",
      recommendation: snap.mfaSupported
        ? "Enforce multi-factor authentication for every privileged (owner/admin) account, then re-assess. Maps to NIST SP 800-53 IA-2(1), ISO 27001 A.8.5, CIS Control 6."
        : "The auth store does not track or enforce MFA for privileged accounts, so MFA cannot be confirmed and is treated as not enforced (no assumption that it is on). Add and enforce MFA for owner/admin accounts. Maps to NIST SP 800-53 IA-2(1), ISO 27001 A.8.5, CIS Control 6.",
    });
  }

  // 2) New-admin detection against the stored baseline. On first run there is no prior
  // set, so we record the baseline and state no prior comparison exists rather than
  // implying clean.
  let newAdmin: { state: NewAdminState; count: number };
  if (priorPrivilegedIds == null) {
    newAdmin = { state: "baseline", count: 0 };
  } else {
    const prior = new Set(priorPrivilegedIds);
    const appeared = snap.privilegedIds.filter((id) => !prior.has(id)).length;
    if (appeared > 0) {
      newAdmin = { state: "detected", count: appeared };
      findings.push({
        title: `${appeared} new or newly elevated privileged account${appeared === 1 ? "" : "s"} since the last assessment`,
        severity: "high",
        recommendation: "A new or newly elevated privileged (owner/admin) account appeared since the last assessment. Confirm each elevation was authorized; an unexpected new admin is a compromise indicator. Counts only are reported, never the accounts. Maps to NIST SP 800-53 AC-2/AC-6, ISO 27001 A.8.2.",
      });
    } else {
      newAdmin = { state: "none", count: 0 };
    }
  }

  // 3) Privileged-account / end-user anomalies, aggregate only (never the accounts).
  if (snap.endUserNew24h >= END_USER_SPIKE_24H) {
    findings.push({
      title: `End-user account creation spike (${snap.endUserNew24h} new in 24h)`,
      severity: "low",
      recommendation: "An unusually high number of end-user accounts were created in the last 24 hours. Confirm the creations are expected (a real onboarding batch) rather than an account-creation abuse signal. Aggregate counts only; no end-user account is identified. Maps to NIST SP 800-53 AC-2.",
    });
  }

  // 4) FIM mass-change indicator. An honest unwired hook when no source is wired, a
  // real burst finding when a source reports one, never a clean bill from no source.
  let fimState: FimState;
  if (snap.fim == null) {
    fimState = "unwired";
    findings.push({
      title: "File-integrity monitoring source not wired",
      severity: "low",
      recommendation: "No file-integrity source (auditd, a checksum baseline or a host feed) is wired, so a mass-change burst cannot be detected and no clean bill is implied. Wire a FIM source on the target host to enable mass-change detection. Maps to NIST SP 800-53 SI-7, ISO 27001 A.8.9.",
    });
  } else if (snap.fim.changes24h >= 50) {
    fimState = "change-detected";
    findings.push({
      title: `File-integrity mass-change detected (${snap.fim.changes24h} files changed in 24h via ${snap.fim.source})`,
      severity: "high",
      recommendation: "A burst of file changes was reported by the file-integrity source in the last 24 hours, a possible tampering or compromise indicator. Investigate the changed-file set on the host and confirm the changes were expected (a deploy) rather than unauthorized. Maps to NIST SP 800-53 SI-7, ISO 27001 A.8.9.",
    });
  } else {
    fimState = "clean";
  }

  return { findings, newAdmin, fimState };
}

const cleanText = (s: string) => s.replace(/\s*[—–]\s*/g, " - ").replace(/\s{2,}/g, " ").trim();

export async function runIdentityAccess(
  orgId: string,
  opts: { store?: IdentityStore; target?: IdentityTarget } = {}
): Promise<IdentityResult> {
  const target: IdentityTarget = opts.target ?? { kind: "estate", orgId };
  const store = opts.store ?? estateIdentityStore(orgId);
  const scope = recordScope(target);

  let snapshot: IdentitySnapshot | null = null;
  try {
    snapshot = await store();
  } catch {
    snapshot = null;
  }

  // The auth store could not be read: an honest unavailable, never a clean bill. The
  // assessment did NOT run, so the verification loop never resolves a prior finding
  // off it (scanRan: false): the open findings stay open until a real read confirms.
  if (snapshot == null) {
    const unavailEv = await recordEvent({ orgId, source: IDENTITY_ACCESS_AGENT, type: "identity.scanned", severity: "info", entityType: scope.entityType, entityId: scope.entityId, payload: { status: "unavailable" } });
    await reconcileCapabilityFindings(
      orgId,
      { sourceAgent: IDENTITY_ACCESS_AGENT, entityType: scope.entityType, entityId: scope.entityId },
      {
        scanRan: false,
        scanEventId: unavailEv.id,
        findings: [{
          title: "Identity and access coverage unavailable",
          severity: "low",
          recommendation: "The target's auth store could not be read, so no identity or access posture is asserted (no clean bill implied). Resolve access to the auth store on the target host and re-assess.",
        }],
      }
    );
    return { status: "unavailable", findings: [], snapshot: null, newAdmin: { state: "baseline", count: 0 }, fimState: "unwired" };
  }

  const prior = await priorBaseline(orgId, scope);
  const { findings, newAdmin, fimState } = identityFindings(snapshot, prior);
  const status: IdentityStatus = findings.length > 0 ? "found" : "clean";

  await recordIdentityFindings(orgId, target, snapshot, findings, newAdmin, fimState, status);
  return { status, findings, snapshot, newAdmin, fimState };
}

// Record the current identity-access findings and the PII-free state. Supersedes the
// prior open set first so a re-assessment reflects current state rather than piling
// up. The event payload carries only counts, roles and the internal privileged-id
// baseline (never name or email).
export async function recordIdentityFindings(
  orgId: string,
  target: IdentityTarget,
  snap: IdentitySnapshot,
  findings: IdentityFinding[],
  newAdmin: { state: NewAdminState; count: number },
  fimState: FimState,
  status: IdentityStatus
): Promise<void> {
  const scope = recordScope(target);

  // The event is recorded FIRST so its id is the proof stored on any finding the Layer
  // 2 verification loop resolves this sweep (a new admin acknowledged, MFA now enforced).
  const ev = await recordEvent({
    orgId,
    source: IDENTITY_ACCESS_AGENT,
    type: "identity.scanned",
    severity: "info",
    entityType: scope.entityType,
    entityId: scope.entityId,
    payload: {
      status,
      // Privileged inventory at role + count level (no PII).
      privilegedRoles: snap.privilegedRoles,
      privilegedCount: snap.privilegedCount,
      // Internal-only baseline for next run's new-admin diff (opaque ids, not PII,
      // never surfaced).
      privilegedIds: snap.privilegedIds,
      mfaSupported: snap.mfaSupported,
      mfaEnforced: snap.mfaEnforcedForPrivileged,
      newAdmin: newAdmin.state,
      newAdminCount: newAdmin.count,
      fim: fimState,
      fimChanges: snap.fim?.changes24h ?? 0,
      // End-user accounts, aggregate only.
      endUserCount: snap.endUserCount,
      endUserNew24h: snap.endUserNew24h,
      findingCount: findings.length,
    },
  });

  const inputs: CapabilityFindingInput[] = findings.map((f) => ({
    title: cleanText(f.title).slice(0, 200),
    severity: f.severity,
    recommendation: cleanText(f.recommendation),
  }));

  // status is "found" or "clean" here (the unavailable path returned earlier), so the
  // assessment ran: a finding that no longer reproduces is auto-resolved with this
  // assessment as proof.
  await reconcileCapabilityFindings(
    orgId,
    { sourceAgent: IDENTITY_ACCESS_AGENT, entityType: scope.entityType, entityId: scope.entityId },
    { scanRan: status !== "unavailable", findings: inputs, scanEventId: ev.id }
  );
}

// The latest recorded identity-access state for a target, or null when none has run.
// Drives the honest catalog card and the panel: a successful assessment (found or
// clean) reads "live"; an assessment that could not read the store reads
// "unavailable", never live and never clean.
export type IdentityStateInfo = {
  status: IdentityStatus;
  privilegedCount: number;
  privilegedRoles: { role: string; count: number }[];
  mfaSupported: boolean;
  mfaEnforced: boolean;
  newAdmin: NewAdminState;
  newAdminCount: number;
  fim: FimState;
  fimChanges: number;
  endUserCount: number;
  endUserNew24h: number;
  findingCount: number;
  scannedAt: Date;
};

export async function identityAccessState(
  orgId: string,
  target: IdentityTarget = { kind: "estate", orgId }
): Promise<IdentityStateInfo | null> {
  const scope = recordScope(target);
  const ev = await prisma.event.findFirst({
    where: { orgId, source: IDENTITY_ACCESS_AGENT, type: "identity.scanned", entityType: scope.entityType, entityId: scope.entityId },
    orderBy: { createdAt: "desc" },
    select: { payload: true, createdAt: true },
  });
  if (!ev) return null;
  const p = (ev.payload ?? {}) as Record<string, unknown>;
  const status: IdentityStatus = p.status === "found" || p.status === "clean" || p.status === "unavailable" ? p.status : "unavailable";
  const newAdmin = (p.newAdmin === "detected" || p.newAdmin === "baseline" || p.newAdmin === "none" ? p.newAdmin : "baseline") as NewAdminState;
  const fim = (p.fim === "unwired" || p.fim === "clean" || p.fim === "change-detected" ? p.fim : "unwired") as FimState;
  return {
    status,
    privilegedCount: typeof p.privilegedCount === "number" ? p.privilegedCount : 0,
    privilegedRoles: Array.isArray(p.privilegedRoles) ? (p.privilegedRoles as { role: string; count: number }[]) : [],
    mfaSupported: p.mfaSupported === true,
    mfaEnforced: p.mfaEnforced === true,
    newAdmin,
    newAdminCount: typeof p.newAdminCount === "number" ? p.newAdminCount : 0,
    fim,
    fimChanges: typeof p.fimChanges === "number" ? p.fimChanges : 0,
    endUserCount: typeof p.endUserCount === "number" ? p.endUserCount : 0,
    endUserNew24h: typeof p.endUserNew24h === "number" ? p.endUserNew24h : 0,
    findingCount: typeof p.findingCount === "number" ? p.findingCount : 0,
    scannedAt: ev.createdAt,
  };
}
