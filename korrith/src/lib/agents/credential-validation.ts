import { createHash } from "node:crypto";
import http from "node:http";
import https from "node:https";

import type { Prisma, Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";
import type { ActiveScope } from "@/lib/profile";
import { earnSeverity } from "@/lib/argus/evidence-invariant";
import { canRunActiveTest, isKillSwitchTripped } from "@/lib/agents/active-testing";
import { resolveTarget } from "@/lib/agents/safe-validation";
import { capabilityOfSource, isSecurityFinding } from "@/lib/cyber";

/*
 * Layer 3 Phase 3: Credential and Access Validation. The first genuinely OFFENSIVE capability, and
 * deliberately the most constrained. On an authorized target it tests whether a WEAK, a vendor
 * DEFAULT, or a REUSED credential is ACCEPTED, and whether a documented access control can be
 * bypassed (a low-privilege or unauthenticated request reaching a protected resource). The goal is
 * to CONFIRM the vulnerability exists, never to crack strong passwords.
 *
 * Every attempt goes through the Phase 1 gate (canRunActiveTest, testType "credential-validation")
 * FIRST and runs ONLY on an ALLOWED decision; the global kill-switch is re-checked between the gate
 * and each attempt and aborts instantly. It is LOCKOUT-AWARE and do-no-harm: it conservatively
 * assumes a lockout threshold and stays well under it, per account, so a real account is NEVER
 * locked (locking an account is a denial of service and is forbidden) and it would rather miss a
 * weak credential than lock the account out. It is rate-limited and gentle.
 *
 * Honest states: a credential is reported ACCEPTED only when an attempt actually confirmed it, never
 * fabricated. SECRET DISCIPLINE: the actual secret is handled minimally and is NEVER surfaced in
 * plaintext in the UI, in reports, in audit, or in logs. Only a sha256 FINGERPRINT is stored, and
 * the finding is "a weak, default, or reused credential is accepted on <target>" with an immediate
 * rotation recommendation. Broken-access-control checks are NON-DESTRUCTIVE confirmations (the
 * protected resource was reachable) that change no data.
 */

export const CREDENTIAL_VALIDATION_TEST_TYPE = "credential-validation";
export const CREDENTIAL_FINDING_SOURCE = "credential-validation";

// Gentle and rate-limited: at most one attempt per this interval per process, with a short request
// timeout so an attempt is light and never hangs.
const ATTEMPT_MIN_INTERVAL_MS = 1500;
const ATTEMPT_TIMEOUT_MS = 4000;
let lastAttemptAt = 0;

// Lockout-awareness, do-no-harm: when the real lockout threshold is unknown we assume a deliberately
// LOW one, and we always stay this many attempts UNDER the threshold, per account. "Rather miss than
// lock": if testing a credential would bring an account near its lockout, we stop instead.
export const ASSUMED_LOCKOUT_THRESHOLD = 5;
export const LOCKOUT_SAFETY_MARGIN = 2;
export function safeAttemptCap(lockoutThreshold?: number | null): number {
  const threshold = lockoutThreshold && lockoutThreshold > 0 ? lockoutThreshold : ASSUMED_LOCKOUT_THRESHOLD;
  return Math.max(1, threshold - LOCKOUT_SAFETY_MARGIN);
}

// ---- secret discipline ------------------------------------------------------------------------

// A confirmed credential is a SECRET. We store only a sha256 fingerprint (so two runs can recognize
// the same accepted credential) and NEVER the plaintext. This is the only representation that ever
// reaches a finding, evidence, audit row, log line or the UI.
export function secretFingerprint(secret: string): string {
  return `sha256:${createHash("sha256").update(secret).digest("hex").slice(0, 16)}`;
}
// An account label can itself be PII (an email). We surface only a masked hint, never the full value,
// so the finding and audit identify "which account" without leaking the identity verbatim.
export function maskAccount(account: string): string {
  const a = account.trim();
  if (!a) return "(account)";
  const head = a.slice(0, 2);
  return `${head}${"*".repeat(Math.max(3, Math.min(8, a.length - 2)))}`;
}

// ---- the injectable offensive boundary --------------------------------------------------------

export type CredentialKind = "weak" | "default" | "reused";
// A candidate to test. The secret is held only for the single attempt; it is fingerprinted, never
// persisted in plaintext.
export type CredentialCandidate = { kind: CredentialKind; username: string; secret: string; note?: string };
export type CredentialAttemptOutcome = { accepted: boolean; method: string; observation: string };
// The execution boundary. Tests inject a deterministic, asserted attempter; the real offensive
// action only runs gated on owned staging (never in CI). It must be non-destructive: a single
// authenticated request, no writes.
export type CredentialAttempter = (input: { target: string; port: number; candidate: CredentialCandidate }) => Promise<CredentialAttemptOutcome>;

export type AccessCheckCandidate = { path: string; privilege: "unauthenticated" | "low-privilege"; expectation: string; note?: string };
export type AccessCheckOutcome = { reachable: boolean; method: string; observation: string };
export type AccessChecker = (input: { target: string; port: number; check: AccessCheckCandidate }) => Promise<AccessCheckOutcome>;

// The default credential attempter: ONE non-destructive HTTP(S) GET with HTTP Basic auth to the
// target's root. A 2xx/3xx means the credential was ACCEPTED; a 401/403 means it was rejected. It
// sends no body, makes no write, and reads only the status line. It only ever runs gated on owned
// staging. A network error is honestly "not accepted", never a fabricated acceptance.
export const defaultCredentialAttempter: CredentialAttempter = ({ target, port, candidate }) =>
  new Promise<CredentialAttemptOutcome>((resolve) => {
    let settled = false;
    const done = (o: CredentialAttemptOutcome) => { if (!settled) { settled = true; resolve(o); } };
    const lib = port === 80 ? http : https;
    const auth = `${candidate.username}:${candidate.secret}`;
    const req = lib.request(
      // SAST suppression (justified, narrow): this agent validates credentials against client sites that
      // legitimately present broken, self-signed or expired certificates; assessing such sites is the
      // whole purpose, so rejectUnauthorized must be off for THIS specific, gated, owned-staging-first
      // outbound assessment connection only. This is an intentional cert-assessment pattern, not a real
      // vulnerability. The rule still fires on any new, unjustified occurrence elsewhere.
      // nosemgrep: korrith-tls-reject-unauthorized-disabled
      { host: target, port, method: "GET", path: "/", timeout: ATTEMPT_TIMEOUT_MS, headers: { Authorization: `Basic ${Buffer.from(auth).toString("base64")}` }, rejectUnauthorized: false },
      (res) => {
        const code = res.statusCode ?? 0;
        res.resume(); // drain, read nothing meaningful
        const accepted = code >= 200 && code < 400;
        done({ accepted, method: "http-basic-auth", observation: accepted ? `${target}:${port} accepted the ${candidate.kind} credential (HTTP ${code}); single authenticated GET, no write` : `${target}:${port} rejected the credential (HTTP ${code})` });
      }
    );
    req.on("timeout", () => { req.destroy(); done({ accepted: false, method: "http-basic-auth", observation: `${target}:${port} did not respond within ${ATTEMPT_TIMEOUT_MS}ms; not accepted` }); });
    req.on("error", (e) => done({ accepted: false, method: "http-basic-auth", observation: `${target}:${port} could not be reached (${e instanceof Error ? e.message : "error"}); not accepted` }));
    req.end();
  });

// The default access checker: ONE non-destructive, UNAUTHENTICATED GET to a documented protected
// path. A 2xx means the protected resource was REACHABLE without authorization (broken access
// control confirmed); a 401/403 means access control held. It writes nothing and changes no data.
export const defaultAccessChecker: AccessChecker = ({ target, port, check }) =>
  new Promise<AccessCheckOutcome>((resolve) => {
    let settled = false;
    const done = (o: AccessCheckOutcome) => { if (!settled) { settled = true; resolve(o); } };
    const lib = port === 80 ? http : https;
    const req = lib.request(
      // SAST suppression (justified, narrow): this access check runs against client sites that may have
      // broken or expired certificates; assessing them is the purpose, so rejectUnauthorized must be off
      // for THIS specific, gated, owned-staging-first outbound assessment connection only. Intentional
      // cert-assessment pattern, not a real vulnerability; the rule still fires on new unjustified uses.
      // nosemgrep: korrith-tls-reject-unauthorized-disabled
      { host: target, port, method: "GET", path: check.path || "/", timeout: ATTEMPT_TIMEOUT_MS, rejectUnauthorized: false },
      (res) => {
        const code = res.statusCode ?? 0;
        res.resume();
        const reachable = code >= 200 && code < 300;
        done({ reachable, method: "unauthenticated-get", observation: reachable ? `${target}:${port}${check.path} was reachable ${check.privilege} (HTTP ${code}); read-only GET, no data changed` : `${target}:${port}${check.path} was not reachable ${check.privilege} (HTTP ${code}); access control held` });
      }
    );
    req.on("timeout", () => { req.destroy(); done({ reachable: false, method: "unauthenticated-get", observation: `${target}:${port}${check.path} did not respond within ${ATTEMPT_TIMEOUT_MS}ms; not reachable` }); });
    req.on("error", (e) => done({ reachable: false, method: "unauthenticated-get", observation: `${target}:${port}${check.path} could not be reached (${e instanceof Error ? e.message : "error"}); not reachable` }));
    req.end();
  });

// ---- the gated engine -------------------------------------------------------------------------

export type CredentialValidationResult =
  | { ran: false; decision: "DENIED"; reason: string }
  | {
      ran: true;
      decision: "ALLOWED";
      authorizationId: string;
      credentialConfirmed: boolean;
      accessBypassConfirmed: boolean;
      attempts: number;
      stoppedForLockout: boolean;
      findingIds: string[];
      observations: string[];
    };

async function rateLimit() {
  const wait = lastAttemptAt + ATTEMPT_MIN_INTERVAL_MS - Date.now();
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));
  lastAttemptAt = Date.now();
}

// Raise the source finding's severity to at least the floor (a confirmed accepted credential or a
// bypassed access control is a serious, validated exploitability signal). Never lowers a severity.
const SEV_ORDER: Severity[] = ["info", "low", "medium", "high", "critical"];
function raised(current: Severity, floor: Severity): Severity {
  return SEV_ORDER.indexOf(current) >= SEV_ORDER.indexOf(floor) ? current : floor;
}

// Create (or refresh) the confirmed credential/access finding for a target, on the SAME entity as
// the source finding so it is scoped and client-boundary-safe. The finding NEVER carries the secret:
// only the credential kind, the masked account hint and the fingerprint. confirmed_live so it
// inherits the "actively validated" marker across UI and reports.
async function upsertConfirmedFinding(
  orgId: string,
  source: { entityType: string; entityId: string },
  spec: { title: string; severity: Severity; recommendation: string; evidence: Prisma.InputJsonObject; derivedFrom: string },
  now: Date
): Promise<string> {
  const open: ("open" | "acknowledged")[] = ["open", "acknowledged"];
  const existing = await prisma.insight.findFirst({ where: { orgId, sourceAgent: CREDENTIAL_FINDING_SOURCE, entityType: source.entityType, entityId: source.entityId, title: spec.title, status: { in: open } }, select: { id: true } });
  if (existing) {
    await prisma.insight.update({ where: { id: existing.id }, data: { severity: earnSeverity(spec.severity, "proven"), recommendation: spec.recommendation, validationStatus: "confirmed_live", validatedAt: now, validationAttemptedAt: now, validationEvidence: spec.evidence } });
    return existing.id;
  }
  const created = await prisma.insight.create({
    data: {
      orgId,
      title: spec.title,
      severity: earnSeverity(spec.severity, "proven"),
      status: "open",
      sourceAgent: CREDENTIAL_FINDING_SOURCE,
      entityType: source.entityType,
      entityId: source.entityId,
      recommendation: spec.recommendation,
      derivedFrom: [spec.derivedFrom],
      validationStatus: "confirmed_live",
      validatedAt: now,
      validationAttemptedAt: now,
      validationEvidence: spec.evidence,
    },
    select: { id: true },
  });
  return created.id;
}

// Validate ONE finding's credential and access posture through the gate. The boundary contract:
// consult canRunActiveTest FIRST (testType "credential-validation") and attempt ONLY on ALLOWED. The
// attempter and accessChecker are injectable (tests inject deterministic, asserted ones); the
// defaults are single-request, non-destructive. lockoutThreshold lets the caller pass a known
// threshold; otherwise a conservative one is assumed and we stay well under it, per account.
export async function validateCredentials(
  orgId: string,
  insightId: string,
  input: {
    environment: string;
    candidates?: CredentialCandidate[];
    accessChecks?: AccessCheckCandidate[];
    attempter?: CredentialAttempter;
    accessChecker?: AccessChecker;
    lockoutThreshold?: number | null;
    // An explicit, already-resolved authorized target (host + port). Used when the source finding's
    // entity does not itself resolve to a host, e.g. a breach-exposure finding scoped to the client whose
    // authorized asset (a verified domain) is the real target. The gate still authorizes this exact target.
    targetOverride?: { target: string; port?: number };
    actorId?: string | null;
    now?: Date;
  }
): Promise<CredentialValidationResult> {
  const now = input.now ?? new Date();
  const candidates = input.candidates ?? [];
  const accessChecks = input.accessChecks ?? [];
  const cap = safeAttemptCap(input.lockoutThreshold);
  const audit = (action: string, after: Prisma.InputJsonObject, entityId: string) =>
    recordAudit({ orgId, actorType: "automation", actorId: input.actorId ?? null, action, entityType: "active-test-credential", entityId, after });

  const insight = await prisma.insight.findFirst({ where: { id: insightId, orgId }, select: { id: true, title: true, sourceAgent: true, entityType: true, entityId: true, severity: true } });
  if (!insight) {
    await recordAudit({ orgId, actorType: "system", actorId: input.actorId ?? null, action: "active-test.credential.skipped", entityType: "active-test-credential", entityId: insightId, after: { reason: "finding not found", decision: "DENIED" } });
    return { ran: false, decision: "DENIED", reason: "finding not found" };
  }

  const resolved = input.targetOverride
    ? { target: input.targetOverride.target.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, ""), port: input.targetOverride.port ?? 443 }
    : await resolveTarget(orgId, insight);
  const { target, port } = resolved;

  // 1) GATE FIRST: the only path to action. The gate audits its own decision.
  const decision = await canRunActiveTest(orgId, { target, testType: CREDENTIAL_VALIDATION_TEST_TYPE, environment: input.environment }, { now, actorId: input.actorId });
  if (!decision.allowed) {
    await recordAudit({ orgId, actorType: "system", actorId: input.actorId ?? null, action: "active-test.credential.skipped", entityType: "active-test-credential", entityId: insight.id, after: { decision: "DENIED", target, testType: CREDENTIAL_VALIDATION_TEST_TYPE, environment: input.environment, reason: decision.reason } });
    return { ran: false, decision: "DENIED", reason: decision.reason };
  }

  // 2) The kill-switch halts instantly, even between the gate decision and the first attempt.
  if (await isKillSwitchTripped(orgId)) {
    await audit("active-test.credential.aborted", { decision: "ABORTED", target, reason: "the global kill-switch tripped before any attempt ran" }, insight.id);
    return { ran: false, decision: "DENIED", reason: "the global kill-switch tripped before any attempt ran" };
  }

  const attempter = input.attempter ?? defaultCredentialAttempter;
  const accessChecker = input.accessChecker ?? defaultAccessChecker;
  const observations: string[] = [];
  const findingIds: string[] = [];
  let attempts = 0;
  let stoppedForLockout = false;
  let credentialConfirmed = false;
  let accessBypassConfirmed = false;

  // ---- credential attempts: lockout-aware, per account ----------------------------------------
  // Group by account so the cap is enforced PER ACCOUNT (lockout is per account). Within an account
  // we stop the moment a credential is accepted (we have our confirmation) or the safe cap is
  // reached (we would rather miss than risk a lockout).
  const byAccount = new Map<string, CredentialCandidate[]>();
  for (const c of candidates) {
    const list = byAccount.get(c.username) ?? [];
    list.push(c);
    byAccount.set(c.username, list);
  }

  for (const [username, list] of byAccount) {
    let accountAttempts = 0;
    for (const candidate of list) {
      if (accountAttempts >= cap) {
        // Stay well under the lockout threshold: stop before risking this account.
        stoppedForLockout = true;
        await audit("active-test.credential.backoff", { account: maskAccount(username), attemptsMade: accountAttempts, safeCap: cap, assumedThreshold: input.lockoutThreshold ?? ASSUMED_LOCKOUT_THRESHOLD, reason: "stayed under the lockout threshold; remaining candidates skipped to avoid locking the account" }, insight.id);
        break;
      }
      // Kill-switch is re-checked before EVERY attempt; it aborts instantly mid-run.
      if (await isKillSwitchTripped(orgId)) {
        await audit("active-test.credential.aborted", { decision: "ABORTED", target, reason: "the global kill-switch tripped mid-run", attemptsMade: attempts }, insight.id);
        return { ran: true, decision: "ALLOWED", authorizationId: decision.authorizationId, credentialConfirmed, accessBypassConfirmed, attempts, stoppedForLockout, findingIds, observations };
      }
      await rateLimit();
      accountAttempts++;
      attempts++;
      const outcome = await attempter({ target, port, candidate });
      observations.push(outcome.observation);
      // The audit NEVER carries the secret: only the kind, the masked account and the result.
      await audit("active-test.credential.attempted", { decision: "ALLOWED", target, port, kind: candidate.kind, account: maskAccount(username), accepted: outcome.accepted, method: outcome.method, authorizationId: decision.authorizationId }, insight.id);

      if (outcome.accepted) {
        credentialConfirmed = true;
        const evidence = {
          probeType: CREDENTIAL_VALIDATION_TEST_TYPE,
          kind: candidate.kind,
          account: maskAccount(username),
          credentialFingerprint: secretFingerprint(candidate.secret),
          method: outcome.method,
          observation: outcome.observation,
          target,
          port,
          authorizationId: decision.authorizationId,
          gateDecision: "ALLOWED",
          confirmedAt: now.toISOString(),
        };
        const fid = await upsertConfirmedFinding(orgId, insight, {
          title: `A weak, default, or reused credential is accepted on ${target}`,
          severity: "critical",
          recommendation: "Rotate this credential IMMEDIATELY and invalidate any active sessions, then enforce a strong unique credential and multi-factor authentication. A weak, default or reused credential that is accepted is a confirmed, directly exploitable access path. The secret itself is never stored or shown here; only its fingerprint is retained.",
          evidence,
          derivedFrom: insight.id,
        }, now);
        findingIds.push(fid);
        await audit("active-test.credential.confirmed", { findingId: fid, kind: candidate.kind, account: maskAccount(username), credentialFingerprint: secretFingerprint(candidate.secret), target }, insight.id);
        // We have our confirmation for this account; stop testing it (do no further harm).
        break;
      }
    }
    if (credentialConfirmed) {
      // One confirmed weak/default/reused credential proves the finding. Mark the source finding
      // confirmed_live and raise its severity; do not keep hammering other accounts.
      break;
    }
  }

  // ---- broken-access-control checks: non-destructive confirmations ----------------------------
  for (const check of accessChecks) {
    if (await isKillSwitchTripped(orgId)) {
      await audit("active-test.access.aborted", { decision: "ABORTED", target, reason: "the global kill-switch tripped mid-run" }, insight.id);
      break;
    }
    await rateLimit();
    attempts++;
    const outcome = await accessChecker({ target, port, check });
    observations.push(outcome.observation);
    await audit("active-test.access.attempted", { decision: "ALLOWED", target, port, path: check.path, privilege: check.privilege, reachable: outcome.reachable, method: outcome.method, authorizationId: decision.authorizationId }, insight.id);
    if (outcome.reachable) {
      accessBypassConfirmed = true;
      const evidence = { probeType: CREDENTIAL_VALIDATION_TEST_TYPE, kind: "broken-access-control", path: check.path, privilege: check.privilege, method: outcome.method, observation: outcome.observation, target, port, authorizationId: decision.authorizationId, gateDecision: "ALLOWED", confirmedAt: now.toISOString() };
      const fid = await upsertConfirmedFinding(orgId, insight, {
        title: `A protected resource is reachable without authorization on ${target}`,
        severity: "high",
        recommendation: "Enforce authorization on this resource server-side and deny unauthenticated and low-privilege access, then re-test. This was confirmed non-destructively (a read-only request reached the resource; no data was changed).",
        evidence,
        derivedFrom: insight.id,
      }, now);
      findingIds.push(fid);
      await audit("active-test.access.confirmed", { findingId: fid, path: check.path, privilege: check.privilege, target }, insight.id);
    }
  }

  // ---- mark the source finding confirmed_live (raised severity) on any confirmation -----------
  if (credentialConfirmed || accessBypassConfirmed) {
    const floor: Severity = credentialConfirmed ? "critical" : "high";
    await prisma.insight.update({
      where: { id: insight.id },
      data: {
        validationStatus: "confirmed_live",
        validatedAt: now,
        validationAttemptedAt: now,
        severity: earnSeverity(raised(insight.severity, floor), "proven"),
        validationEvidence: { probeType: CREDENTIAL_VALIDATION_TEST_TYPE, credentialConfirmed, accessBypassConfirmed, target, port, confirmedAt: now.toISOString(), note: "an active credential/access test confirmed exploitability; the secret is never stored here" },
      },
    });
    await audit("active-test.finding.validated", { validationStatus: "confirmed_live", credentialConfirmed, accessBypassConfirmed, target, raisedTo: raised(insight.severity, floor) }, insight.id);
  } else {
    // No confirmation. Record the honest attempt; NEVER a fabricated acceptance. The finding stays
    // detected-but-unvalidated (a prior confirmation, if any, is not cleared).
    await prisma.insight.update({ where: { id: insight.id }, data: { validationAttemptedAt: now } });
    await audit("active-test.credential.unconfirmed", { target, attempts, stoppedForLockout, note: "no weak, default or reused credential was accepted and no access control was bypassed; not fabricated" }, insight.id);
  }

  return { ran: true, decision: "ALLOWED", authorizationId: decision.authorizationId, credentialConfirmed, accessBypassConfirmed, attempts, stoppedForLockout, findingIds, observations };
}

// ---- Argus prioritization (reasons, never attempts) -------------------------------------------

export type CredentialSurfaceCandidate = { id: string; title: string; severity: string; sourceAgent: string; reason: string };

// The surfaces and accounts worth credential/access testing, RANKED. Argus uses this to PRIORITIZE
// which findings to put through the gated engine; it does NOT attempt anything (no network, no gate
// call, no status change). Only the gated engine attempts. We favour exposed services, login/admin
// surfaces and access-control-relevant findings that are not yet confirmed.
const CREDENTIAL_SURFACE_RE = /login|log[\s-]?in|admin|portal|dashboard|panel|ssh|rdp|ftp|database|db\b|auth|sign[\s-]?in|credential|password|exposed (service|port)|basic auth/i;
export async function credentialSurfacesWorthTesting(orgId: string, scope: ActiveScope, limit = 20): Promise<CredentialSurfaceCandidate[]> {
  const open: ("open" | "acknowledged")[] = ["open", "acknowledged"];
  const where = scope.kind === "client"
    ? { orgId, status: { in: open }, OR: [{ entityType: "client", entityId: scope.clientId }, { entityType: "site", entityId: { in: (await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } })).map((s) => s.id) } }] }
    : { orgId, status: { in: open } };
  const rows = await prisma.insight.findMany({ where, select: { id: true, title: true, severity: true, sourceAgent: true, entityType: true, recommendation: true, validationStatus: true } });
  const order = ["critical", "high", "medium", "low", "info"];
  return rows
    .filter((r) => isSecurityFinding(r) && r.sourceAgent !== CREDENTIAL_FINDING_SOURCE && r.validationStatus !== "confirmed_live" && (r.entityType === "site" || r.sourceAgent.startsWith("host-agent::")))
    .filter((r) => CREDENTIAL_SURFACE_RE.test(`${r.title} ${r.recommendation ?? ""}`))
    .sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity))
    .slice(0, limit)
    .map((r) => ({ id: r.id, title: r.title, severity: r.severity, sourceAgent: capabilityOfSource(r.sourceAgent), reason: `a ${r.severity}-severity ${r.entityType === "site" ? "outside-in" : "host"} authentication or access surface worth a gated, lockout-aware credential/access test (not yet confirmed)` }));
}

// The recent credential/access validation attempts (and their gate decisions) for the control
// surface. NEVER the secret: these rows carry only kind, masked account, result and fingerprint.
export async function credentialRunsForOrg(orgId: string, limit = 30) {
  return prisma.auditEvent.findMany({
    where: { orgId, action: { in: ["active-test.credential.attempted", "active-test.credential.confirmed", "active-test.credential.unconfirmed", "active-test.credential.skipped", "active-test.credential.aborted", "active-test.credential.backoff", "active-test.access.attempted", "active-test.access.confirmed", "active-test.access.aborted"] } },
    orderBy: { createdAt: "desc" },
    take: limit,
    select: { id: true, action: true, actorType: true, entityId: true, after: true, createdAt: true },
  });
}
