import { createHash, randomBytes } from "node:crypto";

import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";
import { htmlToPdf } from "@/lib/report/pdf";
import type { ActiveScope } from "@/lib/profile";
import {
  ACTIVE_TEST_CONSENT_TEMPLATE,
  activeTestConsentContentHash,
  activeTestAgreementBodyView,
  renderExecutedActiveTestAgreementHtml,
  type ActiveTestAgreementBodyView,
} from "@/lib/agents/active-testing-agreement";

/*
 * Layer 3 Phase 1: the active-testing Rules of Engagement authorization, the arming and global
 * kill-switch, and the EXECUTION-BOUNDARY GATE-CHECK. THIS MODULE BUILDS NO OFFENSIVE CAPABILITY:
 * it is the safety foundation. The load-bearing piece is canRunActiveTest, the single path to
 * action that every later active phase must call before acting; it fails CLOSED (default deny) and
 * allows only the exact armed, in-window, scoped, environment-correct case with the kill-switch up.
 *
 * Discipline: owned or signed-scope assets only; staging by default; AUP attested; OFF by default
 * (an authorization must be explicitly armed); a tenant-wide kill-switch; and a full audit of every
 * transition, arm, disarm, kill-switch trip and reset, and EVERY gate decision (allowed and denied,
 * with the reason). PII is the signatory name and title only.
 */

// The authorized active test-type catalog. Layer 3 is built and live, but authorization-gated and
// propose-only: each id below is a real, gated validator that a signed authorization may scope down to,
// and nothing runs without an active, armed authorization. The gate matches a requested test type against
// this set on the authorization, never a free string.
export const ACTIVE_TEST_TYPES = ["safe-validation", "default-credential", "weak-credential", "exposed-service-validation", "credential-validation", "attack-path-validation", "adversary-emulation", "exploit-validation", "phishing-simulation"] as const;
export type ActiveTestType = (typeof ACTIVE_TEST_TYPES)[number];
// The highest-instability test types, held to a harder gate (staging-only EVEN WITH prod-auth, and an
// instability acknowledgment required on the covering authorization): autonomous chained emulation,
// and exploit validation (a real exploit can crash or corrupt the target). Defined here so the gate
// can reference them without importing the engines.
export const ADVERSARY_EMULATION_TEST_TYPE = "adversary-emulation";
export const EXPLOIT_VALIDATION_TEST_TYPE = "exploit-validation";
export const HIGH_INSTABILITY_TEST_TYPES = new Set<string>([ADVERSARY_EMULATION_TEST_TYPE, EXPLOIT_VALIDATION_TEST_TYPE]);
export const ACTIVE_TEST_INTENSITIES = ["low", "standard", "aggressive"] as const;
export const ACTIVE_TEST_ENVIRONMENTS = ["staging", "production"] as const;
export type ActiveTestEnvironment = (typeof ACTIVE_TEST_ENVIRONMENTS)[number];

// The client signing link is single-use and expiring (same discipline as the read-only flow).
export const ATA_SIGN_LINK_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

function hashSignLinkToken(token: string): string {
  return createHash("sha256").update(`active-test-signlink:${token}`).digest("hex");
}

type Now = { now?: Date };
const EMAIL_RE = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i;
function signatoryFieldViolation(value: string): string | null {
  if (EMAIL_RE.test(value)) return "an email address";
  if (/\+?\d[\d\s().-]{6,}\d/.test(value)) return "a phone number";
  return null;
}

function isArmed(auth: { armedAt: Date | null; armExpiresAt: Date | null }, now: Date): boolean {
  return auth.armedAt != null && auth.armExpiresAt != null && auth.armExpiresAt.getTime() > now.getTime();
}
function inWindow(auth: { startsAt: Date; expiresAt: Date }, now: Date): boolean {
  return auth.startsAt.getTime() <= now.getTime() && auth.expiresAt.getTime() > now.getTime();
}

async function orgNameFor(orgId: string): Promise<string> {
  const o = await prisma.org.findUnique({ where: { id: orgId }, select: { name: true } });
  return o?.name ?? "Korrith";
}
async function clientNameFor(orgId: string, clientId: string): Promise<string> {
  const c = await prisma.client.findFirst({ where: { id: clientId, orgId }, select: { name: true } });
  return c?.name ?? "your organization";
}

// ---- create / two-party signing ---------------------------------------------------------------

export type CreateActiveTestInput = {
  clientId: string | null; // null = the estate OWNED-ASSET path (no client consent, AUP still recorded)
  engagementRef: string;
  targetHosts: string[];
  targetDomains: string[];
  testTypes: string[];
  intensity: string;
  environment: string; // staging | production
  startsAt: Date;
  expiresAt: Date;
  authorizedBy: string; // operator signatory (name / title)
  aupProvider: string; // the hosting provider whose AUP was checked
  aupAttestedBy: string; // the operator who attests the AUP (name / title)
  // The instability acknowledgment for adversary emulation (the highest-instability capability). The
  // gate refuses adversary-emulation unless this is recorded on the covering authorization.
  instabilityAck?: boolean;
  instabilityAckBy?: string | null;
  createdBy?: string | null;
};

function validateCreate(input: CreateActiveTestInput): { hosts: string[]; domains: string[]; types: string[] } | string {
  const hosts = [...new Set(input.targetHosts.map((h) => h.trim()).filter(Boolean))];
  const domains = [...new Set(input.targetDomains.map((d) => d.trim().toLowerCase()).filter(Boolean))];
  const types = input.testTypes.filter((t) => (ACTIVE_TEST_TYPES as readonly string[]).includes(t));
  if (hosts.length === 0 && domains.length === 0) return "at least one target host or domain is required";
  if (types.length === 0) return "at least one authorized test type is required";
  if (!(ACTIVE_TEST_INTENSITIES as readonly string[]).includes(input.intensity)) return "a valid intensity (low, standard or aggressive) is required";
  if (!(ACTIVE_TEST_ENVIRONMENTS as readonly string[]).includes(input.environment)) return "a valid environment (staging or production) is required";
  if (!(input.expiresAt.getTime() > input.startsAt.getTime())) return "the permitted window expiry must be after its start";
  if (!input.authorizedBy.trim()) return "the operator signatory (authorized by) is required";
  if (!input.aupProvider.trim() || !input.aupAttestedBy.trim()) return "the hosting-provider AUP attestation (provider and attestor) is required";
  return { hosts, domains, types };
}

async function issueSignLink(authId: string, orgId: string, now: Date, actorId: string | null): Promise<{ token: string; expiresAt: Date }> {
  const token = `katl_${randomBytes(24).toString("hex")}`;
  const expiresAt = new Date(now.getTime() + ATA_SIGN_LINK_TTL_MS);
  await prisma.activeTestAuthorization.update({
    where: { id: authId },
    data: {
      status: "draft",
      signLinkTokenHash: hashSignLinkToken(token),
      signLinkIssuedAt: now,
      signLinkExpiresAt: expiresAt,
      clientSignedBy: null,
      clientSignedTitle: null,
      clientSignedAt: null,
      clientSignMeta: undefined,
      consentVersion: null,
      consentHash: null,
      consentAckAt: null,
      rejectedReason: null,
      rejectedAt: null,
    },
  });
  await recordAudit({ orgId, actorType: "user", actorId, action: "active-test.authorization.link_issued", entityType: "active-test-authorization", entityId: authId, after: { signLinkExpiresAt: expiresAt.toISOString() } });
  return { token, expiresAt };
}

export type CreateActiveTestResult = { id: string; signToken?: string; signLinkExpiresAt?: Date };

// Draft (client path) or directly create active (estate OWNED-ASSET path) a Rules of Engagement
// authorization. The AUP attestation and staging designation are recorded for EVERY authorization.
// The estate owned-asset path needs no client consent and is created ACTIVE (the operator's own
// infrastructure), with the operator as the recorded countersignatory.
export async function createActiveTestAuthorization(orgId: string, input: CreateActiveTestInput, opts: Now = {}): Promise<CreateActiveTestResult> {
  const now = opts.now ?? new Date();
  const v = validateCreate(input);
  if (typeof v === "string") throw new Error(v);
  const base = {
    orgId,
    clientId: input.clientId,
    engagementRef: input.engagementRef.trim(),
    targetHosts: v.hosts,
    targetDomains: v.domains,
    testTypes: v.types,
    intensity: input.intensity,
    environment: input.environment,
    startsAt: input.startsAt,
    expiresAt: input.expiresAt,
    authorizedBy: input.authorizedBy.trim(),
    aupProvider: input.aupProvider.trim(),
    aupAttestedBy: input.aupAttestedBy.trim(),
    aupAttestedAt: now,
    // The instability acknowledgment (adversary emulation): recorded only when explicitly given.
    instabilityAck: input.instabilityAck === true,
    instabilityAckBy: input.instabilityAck === true ? (input.instabilityAckBy?.trim() || input.authorizedBy.trim()) : null,
    instabilityAckAt: input.instabilityAck === true ? now : null,
    createdBy: input.createdBy ?? null,
  };

  if (input.clientId == null) {
    // Estate owned-asset path: active immediately, the operator is the recorded countersignatory.
    const rec = await prisma.activeTestAuthorization.create({ data: { ...base, owned: true, status: "active", countersignedBy: input.authorizedBy.trim(), countersignedAt: now } });
    await recordAudit({ orgId, actorType: "user", actorId: input.createdBy ?? null, action: "active-test.authorization.created_owned", entityType: "active-test-authorization", entityId: rec.id, after: { owned: true, targets: [...v.hosts, ...v.domains], testTypes: v.types, environment: input.environment, intensity: input.intensity, startsAt: input.startsAt.toISOString(), expiresAt: input.expiresAt.toISOString(), aupProvider: base.aupProvider, aupAttestedBy: base.aupAttestedBy } });
    return { id: rec.id };
  }

  // Client path: draft + issue the single-use client signing link.
  const rec = await prisma.activeTestAuthorization.create({ data: { ...base, owned: false, status: "draft" } });
  await recordAudit({ orgId, actorType: "user", actorId: input.createdBy ?? null, action: "active-test.authorization.drafted", entityType: "active-test-authorization", entityId: rec.id, after: { clientId: input.clientId, targets: [...v.hosts, ...v.domains], testTypes: v.types, environment: input.environment, intensity: input.intensity, startsAt: input.startsAt.toISOString(), expiresAt: input.expiresAt.toISOString(), aupProvider: base.aupProvider, aupAttestedBy: base.aupAttestedBy } });
  const link = await issueSignLink(rec.id, orgId, now, input.createdBy ?? null);
  return { id: rec.id, signToken: link.token, signLinkExpiresAt: link.expiresAt };
}

export async function issueActiveTestSigningLink(orgId: string, authId: string, opts: Now & { actorId?: string | null } = {}): Promise<{ ok: true; signToken: string; signLinkExpiresAt: Date } | { ok: false; reason: string }> {
  const now = opts.now ?? new Date();
  const auth = await prisma.activeTestAuthorization.findFirst({ where: { id: authId, orgId } });
  if (!auth) return { ok: false, reason: "authorization not found" };
  if (auth.clientId == null) return { ok: false, reason: "an estate owned-asset authorization has no client signing link" };
  if (auth.status === "active") return { ok: false, reason: "this authorization is already active; revoke it to issue a new one" };
  if (auth.status === "revoked") return { ok: false, reason: "this authorization is revoked; draft a new one" };
  const link = await issueSignLink(auth.id, orgId, now, opts.actorId ?? null);
  return { ok: true, signToken: link.token, signLinkExpiresAt: link.expiresAt };
}

// ---- the boundary-safe signing view -----------------------------------------------------------

export type ActiveTestSigningView = {
  clientName: string;
  engagementRef: string;
  targetHosts: string[];
  targetDomains: string[];
  testTypes: string[];
  intensity: string;
  environment: string;
  startsAt: Date;
  expiresAt: Date;
  authorizedBy: string;
  aupProvider: string;
  signLinkExpiresAt: Date | null;
  consent: { version: string; text: string; hash: string };
  agreement: ActiveTestAgreementBodyView;
};
export type ActiveTestSigningLookup =
  | { ok: true; view: ActiveTestSigningView }
  | { ok: false; reason: string; state: "not_found" | "expired" | "already_signed" | "rejected" | "revoked" };

async function buildSigningView(auth: { orgId: string; clientId: string | null; engagementRef: string; targetHosts: string[]; targetDomains: string[]; testTypes: string[]; intensity: string; environment: string; startsAt: Date; expiresAt: Date; authorizedBy: string; aupProvider: string | null; aupAttestedBy: string | null; signLinkExpiresAt: Date | null }, consentHash: string): Promise<ActiveTestSigningView> {
  const clientName = auth.clientId ? await clientNameFor(auth.orgId, auth.clientId) : "your organization";
  const operatorOrgName = await orgNameFor(auth.orgId);
  const agreementInput = { operatorOrgName, clientName, engagementRef: auth.engagementRef, targetHosts: auth.targetHosts, targetDomains: auth.targetDomains, testTypes: auth.testTypes, intensity: auth.intensity, environment: auth.environment, startsAt: auth.startsAt, expiresAt: auth.expiresAt, authorizedBy: auth.authorizedBy, aupProvider: auth.aupProvider ?? "the hosting provider", aupAttestedBy: auth.aupAttestedBy ?? auth.authorizedBy };
  return {
    clientName,
    engagementRef: auth.engagementRef,
    targetHosts: auth.targetHosts,
    targetDomains: auth.targetDomains,
    testTypes: auth.testTypes,
    intensity: auth.intensity,
    environment: auth.environment,
    startsAt: auth.startsAt,
    expiresAt: auth.expiresAt,
    authorizedBy: auth.authorizedBy,
    aupProvider: auth.aupProvider ?? "the hosting provider",
    signLinkExpiresAt: auth.signLinkExpiresAt,
    consent: { version: ACTIVE_TEST_CONSENT_TEMPLATE.version, text: ACTIVE_TEST_CONSENT_TEMPLATE.text, hash: consentHash },
    agreement: activeTestAgreementBodyView(agreementInput),
  };
}

export async function getActiveTestAuthorizationForSigning(token: string, now: Date = new Date()): Promise<ActiveTestSigningLookup> {
  if (!token) return { ok: false, reason: "this signing link is not recognized", state: "not_found" };
  const auth = await prisma.activeTestAuthorization.findUnique({ where: { signLinkTokenHash: hashSignLinkToken(token) } });
  if (!auth) return { ok: false, reason: "this signing link is not recognized, or it has already been used", state: "not_found" };
  if (auth.status === "revoked") return { ok: false, reason: "this authorization has been revoked", state: "revoked" };
  if (auth.status === "rejected") return { ok: false, reason: "this authorization was not approved in review; your contact will send a new signing link if it is reissued", state: "rejected" };
  if (auth.status === "client_signed" || auth.status === "active") return { ok: false, reason: "this authorization has already been signed; no further action is needed", state: "already_signed" };
  if (auth.signLinkExpiresAt && auth.signLinkExpiresAt.getTime() <= now.getTime()) return { ok: false, reason: "this signing link has expired; your contact can issue a new one", state: "expired" };
  return { ok: true, view: await buildSigningView(auth, activeTestConsentContentHash()) };
}

export type ActiveTestSignInput = { name: string; title: string; consentAck: boolean; consentVersion: string; consentHash: string; meta?: { ip?: string | null; userAgent?: string | null } };
export type ActiveTestSignResult = { ok: true; view: ActiveTestSigningView } | { ok: false; reason: string };

export async function clientSignActiveTestAuthorization(token: string, input: ActiveTestSignInput, opts: Now = {}): Promise<ActiveTestSignResult> {
  const now = opts.now ?? new Date();
  const name = input.name.trim();
  const title = input.title.trim();
  if (!name) return { ok: false, reason: "your full name is required to sign" };
  if (!title) return { ok: false, reason: "your title is required to sign" };
  const nv = signatoryFieldViolation(name) ?? signatoryFieldViolation(title);
  if (nv) return { ok: false, reason: `please enter your name and title only (we cannot accept ${nv} here)` };

  const currentHash = activeTestConsentContentHash();
  if (!input.consentAck) return { ok: false, reason: "you must acknowledge the active-testing consent before signing" };
  if (input.consentVersion !== ACTIVE_TEST_CONSENT_TEMPLATE.version || input.consentHash !== currentHash) {
    return { ok: false, reason: "the consent has been updated; please reload this page and review the current active-testing consent before signing" };
  }

  const auth = await prisma.activeTestAuthorization.findUnique({ where: { signLinkTokenHash: hashSignLinkToken(token) } });
  if (!auth) return { ok: false, reason: "this signing link is not recognized, or it has already been used" };
  if (auth.status !== "draft") return { ok: false, reason: "this authorization can no longer be signed from this link" };
  if (auth.signLinkExpiresAt && auth.signLinkExpiresAt.getTime() <= now.getTime()) return { ok: false, reason: "this signing link has expired; your contact can issue a new one" };

  const claimed = await prisma.activeTestAuthorization.updateMany({
    where: { id: auth.id, status: "draft", signLinkTokenHash: auth.signLinkTokenHash },
    data: {
      status: "client_signed",
      clientSignedBy: name,
      clientSignedTitle: title,
      clientSignedAt: now,
      clientSignMeta: { ip: input.meta?.ip ?? null, userAgent: input.meta?.userAgent ?? null, signedAt: now.toISOString() },
      consentVersion: ACTIVE_TEST_CONSENT_TEMPLATE.version,
      consentHash: currentHash,
      consentAckAt: now,
      signLinkTokenHash: null,
      signLinkExpiresAt: null,
    },
  });
  if (claimed.count !== 1) return { ok: false, reason: "this signing link has already been used" };
  await recordAudit({ orgId: auth.orgId, actorType: "user", actorId: null, action: "active-test.authorization.consent_acknowledged", entityType: "active-test-authorization", entityId: auth.id, after: { consentVersion: ACTIVE_TEST_CONSENT_TEMPLATE.version, consentHash: currentHash, consentAckAt: now.toISOString(), by: name } });
  await recordAudit({ orgId: auth.orgId, actorType: "user", actorId: null, action: "active-test.authorization.client_signed", entityType: "active-test-authorization", entityId: auth.id, after: { clientSignedBy: name, clientSignedTitle: title, clientSignedAt: now.toISOString(), consentVersion: ACTIVE_TEST_CONSENT_TEMPLATE.version, consentHash: currentHash } });
  return { ok: true, view: await buildSigningView({ ...auth, signLinkExpiresAt: null }, currentHash) };
}

export async function countersignActiveTestAuthorization(orgId: string, authId: string, input: { countersignedBy: string }, opts: Now = {}): Promise<{ ok: boolean; reason: string }> {
  const now = opts.now ?? new Date();
  const by = input.countersignedBy.trim();
  if (!by) return { ok: false, reason: "the estate countersignatory (name / title) is required" };
  const auth = await prisma.activeTestAuthorization.findFirst({ where: { id: authId, orgId } });
  if (!auth) return { ok: false, reason: "authorization not found" };
  if (auth.status !== "client_signed") return { ok: false, reason: "only a client-signed authorization can be countersigned" };
  if (!auth.clientSignedBy || !auth.clientSignedTitle || !auth.clientSignedAt || !auth.consentVersion || !auth.consentHash || !auth.consentAckAt) {
    return { ok: false, reason: "the client signature or consent record is incomplete; re-issue the signing link" };
  }
  const org = await prisma.org.findUnique({ where: { id: orgId }, select: { name: true } });
  const html = renderExecutedActiveTestAgreementHtml({
    operatorOrgName: org?.name ?? "Korrith",
    clientName: auth.clientId ? await clientNameFor(orgId, auth.clientId) : "the client",
    engagementRef: auth.engagementRef,
    targetHosts: auth.targetHosts,
    targetDomains: auth.targetDomains,
    testTypes: auth.testTypes,
    intensity: auth.intensity,
    environment: auth.environment,
    startsAt: auth.startsAt,
    expiresAt: auth.expiresAt,
    authorizedBy: auth.authorizedBy,
    aupProvider: auth.aupProvider ?? "the hosting provider",
    aupAttestedBy: auth.aupAttestedBy ?? auth.authorizedBy,
    clientSignedBy: auth.clientSignedBy,
    clientSignedTitle: auth.clientSignedTitle,
    clientSignedAt: auth.clientSignedAt,
    countersignedBy: by,
    countersignedAt: now,
    consentVersion: auth.consentVersion,
    consentHash: auth.consentHash,
    consentAckAt: auth.consentAckAt,
  });
  let pdf: Uint8Array;
  try {
    pdf = await htmlToPdf(html);
  } catch (e) {
    return { ok: false, reason: `could not generate the executed agreement PDF, so the authorization was not activated: ${e instanceof Error ? e.message : "render failed"}` };
  }
  await prisma.activeTestAuthorization.update({ where: { id: auth.id }, data: { status: "active", countersignedBy: by, countersignedAt: now, executedPdf: Buffer.from(pdf), executedAgreementAt: now } });
  await recordAudit({ orgId, actorType: "user", actorId: null, action: "active-test.authorization.countersigned", entityType: "active-test-authorization", entityId: auth.id, after: { countersignedBy: by, countersignedAt: now.toISOString(), consentVersion: auth.consentVersion, consentHash: auth.consentHash } });
  await recordAudit({ orgId, actorType: "user", actorId: null, action: "active-test.authorization.executed_pdf_generated", entityType: "active-test-authorization", entityId: auth.id, after: { executedAgreementAt: now.toISOString(), bytes: pdf.byteLength } });
  return { ok: true, reason: "Active-testing authorization countersigned and active. It can now be ARMED for the engagement (off by default until armed)." };
}

export async function rejectActiveTestAuthorization(orgId: string, authId: string, input: { reason: string; actorId?: string | null }, opts: Now = {}): Promise<{ ok: boolean; reason: string }> {
  const now = opts.now ?? new Date();
  const why = input.reason.trim();
  if (!why) return { ok: false, reason: "a rejection reason is required" };
  const auth = await prisma.activeTestAuthorization.findFirst({ where: { id: authId, orgId } });
  if (!auth) return { ok: false, reason: "authorization not found" };
  if (auth.status !== "client_signed") return { ok: false, reason: "only a client-signed authorization can be rejected in review" };
  await prisma.activeTestAuthorization.update({ where: { id: auth.id }, data: { status: "rejected", rejectedReason: why, rejectedAt: now } });
  await recordAudit({ orgId, actorType: "user", actorId: input.actorId ?? null, action: "active-test.authorization.rejected", entityType: "active-test-authorization", entityId: auth.id, after: { rejectedReason: why, rejectedAt: now.toISOString() } });
  return { ok: true, reason: "Authorization rejected. Re-issue a signing link to restart, if appropriate." };
}

// Revoke an authorization: it is no longer active and is disarmed immediately. Audited.
export async function revokeActiveTestAuthorization(orgId: string, authId: string, opts: Now & { actorId?: string | null } = {}): Promise<boolean> {
  const now = opts.now ?? new Date();
  const auth = await prisma.activeTestAuthorization.findFirst({ where: { id: authId, orgId } });
  if (!auth || auth.status === "revoked") return false;
  await prisma.activeTestAuthorization.update({ where: { id: auth.id }, data: { status: "revoked", revokedAt: now, armedAt: null, armedBy: null, armExpiresAt: null } });
  await recordAudit({ orgId, actorType: "user", actorId: opts.actorId ?? null, action: "active-test.authorization.revoked", entityType: "active-test-authorization", entityId: auth.id, after: { revokedAt: now.toISOString() } });
  return true;
}

export async function getExecutedActiveTestAgreementPdf(orgId: string, authId: string): Promise<{ pdf: Buffer; engagementRef: string } | null> {
  const auth = await prisma.activeTestAuthorization.findFirst({ where: { id: authId, orgId }, select: { executedPdf: true, engagementRef: true } });
  if (!auth || !auth.executedPdf) return null;
  return { pdf: Buffer.from(auth.executedPdf), engagementRef: auth.engagementRef };
}

// ---- arming (off by default) ------------------------------------------------------------------

// Arm an ACTIVE authorization for an engagement: a deliberate operator action, time-boxed to the
// window (auto-disarms at armExpiresAt). Refused if the authorization is not active, outside its
// window, or the kill-switch is tripped. Audited.
export async function armAuthorization(orgId: string, authId: string, input: { armedBy: string; until?: Date; actorId?: string | null }, opts: Now = {}): Promise<{ ok: boolean; reason: string; armExpiresAt?: Date }> {
  const now = opts.now ?? new Date();
  const by = input.armedBy.trim();
  if (!by) return { ok: false, reason: "the arming operator (name / title) is required" };
  if (await isKillSwitchTripped(orgId)) return { ok: false, reason: "the global kill-switch is tripped; reset it before arming anything" };
  const auth = await prisma.activeTestAuthorization.findFirst({ where: { id: authId, orgId } });
  if (!auth) return { ok: false, reason: "authorization not found" };
  if (auth.status !== "active") return { ok: false, reason: "only an active (both-signed or estate owned-asset) authorization can be armed" };
  if (!inWindow(auth, now)) return { ok: false, reason: "the authorization is outside its permitted time window; it cannot be armed" };
  // Time-boxed to the window: the arm can never outlast the authorization window.
  const requested = input.until && input.until.getTime() > now.getTime() ? input.until : auth.expiresAt;
  const armExpiresAt = new Date(Math.min(requested.getTime(), auth.expiresAt.getTime()));
  await prisma.activeTestAuthorization.update({ where: { id: auth.id }, data: { armedAt: now, armedBy: by, armExpiresAt } });
  await recordAudit({ orgId, actorType: "user", actorId: input.actorId ?? null, action: "active-test.armed", entityType: "active-test-authorization", entityId: auth.id, after: { armedBy: by, armedAt: now.toISOString(), armExpiresAt: armExpiresAt.toISOString(), targets: [...auth.targetHosts, ...auth.targetDomains] } });
  return { ok: true, reason: "Armed for the engagement, time-boxed to the window.", armExpiresAt };
}

export async function disarmAuthorization(orgId: string, authId: string, opts: Now & { actorId?: string | null } = {}): Promise<{ ok: boolean; reason: string }> {
  const now = opts.now ?? new Date();
  const auth = await prisma.activeTestAuthorization.findFirst({ where: { id: authId, orgId } });
  if (!auth) return { ok: false, reason: "authorization not found" };
  await prisma.activeTestAuthorization.update({ where: { id: auth.id }, data: { armedAt: null, armedBy: null, armExpiresAt: null } });
  await recordAudit({ orgId, actorType: "user", actorId: opts.actorId ?? null, action: "active-test.disarmed", entityType: "active-test-authorization", entityId: auth.id, after: { disarmedAt: now.toISOString() } });
  return { ok: true, reason: "Disarmed." };
}

// ---- global kill-switch -----------------------------------------------------------------------

export async function isKillSwitchTripped(orgId: string): Promise<boolean> {
  const ks = await prisma.activeTestKillSwitch.findUnique({ where: { orgId }, select: { tripped: true } });
  return ks?.tripped === true;
}
export type KillSwitchState = { tripped: boolean; trippedAt: Date | null; trippedBy: string | null; trippedReason: string | null; resetAt: Date | null; resetBy: string | null };
export async function killSwitchState(orgId: string): Promise<KillSwitchState> {
  const ks = await prisma.activeTestKillSwitch.findUnique({ where: { orgId } });
  return { tripped: ks?.tripped === true, trippedAt: ks?.trippedAt ?? null, trippedBy: ks?.trippedBy ?? null, trippedReason: ks?.trippedReason ?? null, resetAt: ks?.resetAt ?? null, resetBy: ks?.resetBy ?? null };
}

// Trip the global kill-switch: immediately DISARM EVERYTHING and halt all active testing. Nothing
// can be armed again until it is explicitly reset. Instant and audited.
export async function tripKillSwitch(orgId: string, input: { trippedBy: string; reason?: string; actorId?: string | null }, opts: Now = {}): Promise<{ ok: boolean; reason: string }> {
  const now = opts.now ?? new Date();
  const by = input.trippedBy.trim();
  if (!by) return { ok: false, reason: "the operator tripping the kill-switch (name / title) is required" };
  const disarmed = await prisma.activeTestAuthorization.updateMany({ where: { orgId, armedAt: { not: null } }, data: { armedAt: null, armedBy: null, armExpiresAt: null } });
  await prisma.activeTestKillSwitch.upsert({
    where: { orgId },
    create: { orgId, tripped: true, trippedAt: now, trippedBy: by, trippedReason: input.reason?.trim() || null },
    update: { tripped: true, trippedAt: now, trippedBy: by, trippedReason: input.reason?.trim() || null, resetAt: null, resetBy: null },
  });
  await recordAudit({ orgId, actorType: "user", actorId: input.actorId ?? null, action: "active-test.killswitch.tripped", entityType: "active-test-killswitch", entityId: orgId, after: { trippedBy: by, trippedAt: now.toISOString(), reason: input.reason?.trim() || null, disarmedEngagements: disarmed.count } });
  return { ok: true, reason: `Kill-switch tripped. ${disarmed.count} engagement(s) disarmed; all active testing is halted until the kill-switch is reset.` };
}

export async function resetKillSwitch(orgId: string, input: { resetBy: string; actorId?: string | null }, opts: Now = {}): Promise<{ ok: boolean; reason: string }> {
  const now = opts.now ?? new Date();
  const by = input.resetBy.trim();
  if (!by) return { ok: false, reason: "the operator resetting the kill-switch (name / title) is required" };
  const ks = await prisma.activeTestKillSwitch.findUnique({ where: { orgId } });
  if (!ks || !ks.tripped) return { ok: false, reason: "the kill-switch is not tripped" };
  await prisma.activeTestKillSwitch.update({ where: { orgId }, data: { tripped: false, resetAt: now, resetBy: by } });
  await recordAudit({ orgId, actorType: "user", actorId: input.actorId ?? null, action: "active-test.killswitch.reset", entityType: "active-test-killswitch", entityId: orgId, after: { resetBy: by, resetAt: now.toISOString() } });
  return { ok: true, reason: "Kill-switch reset. Nothing is armed; arm an authorization deliberately to resume." };
}

// ---- the EXECUTION-BOUNDARY GATE-CHECK (the load-bearing piece) --------------------------------

export type GateInput = { target: string; testType: string; environment: string; engagementId?: string | null };
export type GateDecision = { allowed: true; authorizationId: string; reason: string } | { allowed: false; reason: string };

// ---- The autonomic safety governor (enhances this one gate; never a parallel gate) -------------
//
// The governor adds LIMITS and a MONITOR/HALT on top of the existing enforcement, all inside this same
// chokepoint so every autonomous Layer 3 action inherits it with no re-pointing. It is SAFETY-ONLY: it
// can only RESTRICT (deny more), it never grants authorization, adds no technique, and never bypasses a
// human gate. The functions below set per-engagement caps and record an anomaly-halt; none of them can
// create, activate, sign or arm an authorization (that is the human flow above).

// The rolling window for the rate ceiling (maxConcurrency): the most authorized actions an engagement
// may start within this window.
const GOVERNOR_RATE_WINDOW_MS = 60_000;

export type EngagementCaps = { maxActions?: number | null; maxTargets?: number | null; maxConcurrency?: number | null };

// Set (or clear) an engagement's governor caps. RESTRICT-ONLY: a cap can only deny more; it can never
// grant authorization or widen scope. Returns false if no such authorization exists for the org.
export async function setEngagementCaps(orgId: string, authId: string, caps: EngagementCaps, opts: Now & { actorId?: string | null } = {}): Promise<boolean> {
  const r = await prisma.activeTestAuthorization.updateMany({ where: { id: authId, orgId }, data: { maxActions: caps.maxActions ?? null, maxTargets: caps.maxTargets ?? null, maxConcurrency: caps.maxConcurrency ?? null } });
  if (r.count === 0) return false;
  await recordAudit({ orgId, actorType: "user", actorId: opts.actorId ?? null, action: "active-test.governor.caps-set", entityType: "active-test-authorization", entityId: authId, after: { maxActions: caps.maxActions ?? null, maxTargets: caps.maxTargets ?? null, maxConcurrency: caps.maxConcurrency ?? null } });
  return true;
}

// Anomaly-halt an engagement: an action outside the authorized scope, an unexpected target, or a
// boundary approach halts the engagement. After a halt, every action under it is denied (fail-closed)
// until a human re-authorizes (a new authorization). RESTRICT-ONLY. Returns false if not found.
export async function anomalyHalt(orgId: string, authId: string, reason: string, opts: Now & { actorId?: string | null } = {}): Promise<boolean> {
  const now = opts.now ?? new Date();
  const r = await prisma.activeTestAuthorization.updateMany({ where: { id: authId, orgId, haltedAt: null }, data: { haltedAt: now, haltedReason: reason } });
  if (r.count === 0) return false;
  await recordAudit({ orgId, actorType: "system", actorId: opts.actorId ?? null, action: "active-test.governor.anomaly-halt", entityType: "active-test-authorization", entityId: authId, after: { decision: "HALTED", reason } });
  return true;
}

// The honest governor state for an engagement (read-only): its caps, how many actions it has authorized,
// and whether it is halted. Used by the control surface and tests. Moves no score.
export async function engagementGovernorState(orgId: string, authId: string): Promise<{ found: boolean; halted: boolean; haltedReason: string | null; maxActions: number | null; maxTargets: number | null; maxConcurrency: number | null; actionsUsed: number; targetsUsed: number }> {
  const a = await prisma.activeTestAuthorization.findFirst({ where: { id: authId, orgId }, select: { startsAt: true, haltedAt: true, haltedReason: true, maxActions: true, maxTargets: true, maxConcurrency: true } });
  if (!a) return { found: false, halted: false, haltedReason: null, maxActions: null, maxTargets: null, maxConcurrency: null, actionsUsed: 0, targetsUsed: 0 };
  const used = await governorUsage(orgId, authId, a.startsAt);
  return { found: true, halted: a.haltedAt != null, haltedReason: a.haltedReason, maxActions: a.maxActions, maxTargets: a.maxTargets, maxConcurrency: a.maxConcurrency, actionsUsed: used.count, targetsUsed: used.targets.size };
}

// The engagement's authorized-action usage since its window start, read from the gate's own audit trail
// (the actions it allowed). Bounded by the engagement window. Used by the cap check and the state reader.
async function governorUsage(orgId: string, authId: string, since: Date): Promise<{ count: number; targets: Set<string>; recent: number }> {
  const now = Date.now();
  const events = await prisma.auditEvent.findMany({ where: { orgId, action: "active-test.gate.allowed", createdAt: { gte: since } }, select: { after: true, createdAt: true } });
  const mine = events.filter((e) => (e.after as { authorizationId?: string } | null)?.authorizationId === authId);
  const targets = new Set(mine.map((e) => (e.after as { target?: string } | null)?.target).filter((t): t is string => !!t));
  const recent = mine.filter((e) => now - e.createdAt.getTime() < GOVERNOR_RATE_WINDOW_MS).length;
  return { count: mine.length, targets, recent };
}

// The governor cap check for one eligible authorization against a target. Returns a denial reason when
// the engagement is over a cap, else null. RESTRICT-ONLY: with no caps set (all null) it never denies.
async function governorCapDenial(orgId: string, a: { id: string; startsAt: Date; maxActions: number | null; maxTargets: number | null; maxConcurrency: number | null }, target: string): Promise<string | null> {
  if (a.maxActions == null && a.maxTargets == null && a.maxConcurrency == null) return null;
  const used = await governorUsage(orgId, a.id, a.startsAt);
  if (a.maxActions != null && used.count >= a.maxActions) return `over the per-engagement action cap (${a.maxActions}) for authorization ${a.id}`;
  if (a.maxTargets != null && !used.targets.has(target) && used.targets.size >= a.maxTargets) return `over the blast-radius target cap (${a.maxTargets} distinct targets) for authorization ${a.id}`;
  if (a.maxConcurrency != null && used.recent >= a.maxConcurrency) return `over the rate cap (${a.maxConcurrency} actions per ${Math.round(GOVERNOR_RATE_WINDOW_MS / 1000)}s) for authorization ${a.id}`;
  return null;
}

// The ONLY path to action. Returns ALLOWED only if ALL hold: the kill-switch is not tripped; a
// current, ACTIVE, ARMED, in-window authorization covers that EXACT target and test type; and the
// target is staging (or the authorization explicitly permits production). Otherwise a precise
// refusal. Fails CLOSED: unknown target, expired window, disarmed, wrong test type, or
// production-without-production-authorization all DENY. Every decision is audited (allowed and
// denied, with the reason, target, test type and environment).
export async function canRunActiveTest(orgId: string, input: GateInput, opts: Now & { actorId?: string | null; audit?: boolean } = {}): Promise<GateDecision> {
  const now = opts.now ?? new Date();
  const audit = opts.audit !== false;
  const target = (input.target ?? "").trim();
  const testType = (input.testType ?? "").trim();
  const environment = (input.environment ?? "").trim();

  const deny = async (reason: string): Promise<GateDecision> => {
    if (audit) await recordAudit({ orgId, actorType: "system", actorId: opts.actorId ?? null, action: "active-test.gate.denied", entityType: "active-test-gate", entityId: target || "unknown", after: { decision: "DENIED", target, testType, environment, reason } });
    return { allowed: false, reason };
  };
  const allow = async (authorizationId: string): Promise<GateDecision> => {
    const reason = `armed authorization ${authorizationId} covers this target, test type, window and environment`;
    if (audit) await recordAudit({ orgId, actorType: "system", actorId: opts.actorId ?? null, action: "active-test.gate.allowed", entityType: "active-test-gate", entityId: target, after: { decision: "ALLOWED", target, testType, environment, authorizationId } });
    return { allowed: true, authorizationId, reason };
  };

  if (!target) return deny("no target supplied; active testing is denied (fail-closed)");
  if (!testType) return deny("no test type supplied; active testing is denied (fail-closed)");
  if (!(ACTIVE_TEST_ENVIRONMENTS as readonly string[]).includes(environment)) return deny(`unknown environment "${environment || "(none)"}"; active testing is denied (fail-closed)`);

  // 0) Kill-switch: tripped halts everything (this is what halts ALL in-flight autonomous validation at
  //    once: one trip and every subsequent gate decision, for every engagement, denies here).
  if (await isKillSwitchTripped(orgId)) return deny("the global kill-switch is tripped; all active testing is halted until it is reset");

  // 1) An ACTIVE authorization that covers this exact target (host or domain).
  const active = await prisma.activeTestAuthorization.findMany({ where: { orgId, status: "active" } });

  // 1a) GOVERNOR MONITOR + ANOMAL-HALT: if the action declares the engagement it is running under, and
  //     that engagement does NOT cover this exact target, the autonomous run has reached outside its
  //     authorized scope. Halt the engagement, record why, and deny (fail-closed). This can only
  //     restrict: it never widens scope and never allows an out-of-scope action.
  if (input.engagementId) {
    const eng = active.find((a) => a.id === input.engagementId);
    if (eng && !(eng.targetHosts.includes(target) || eng.targetDomains.includes(target))) {
      await anomalyHalt(orgId, eng.id, `an autonomous action under engagement ${eng.id} targeted "${target}", outside its authorized scope`, { now, actorId: opts.actorId });
      return deny(`anomaly: the action targeted "${target}", outside engagement ${eng.id}'s authorized scope; the engagement is halted`);
    }
  }

  const coveringTarget = active.filter((a) => a.targetHosts.includes(target) || a.targetDomains.includes(target));
  if (coveringTarget.length === 0) return deny(`no active rules-of-engagement authorization covers target "${target}"`);

  // 2) ...and the requested test type.
  const coveringType = coveringTarget.filter((a) => a.testTypes.includes(testType));
  if (coveringType.length === 0) return deny(`the authorization covering target "${target}" does not authorize test type "${testType}" (authorized: ${[...new Set(coveringTarget.flatMap((a) => a.testTypes))].join(", ") || "none"})`);

  // 3) ...within the permitted time window.
  const current = coveringType.filter((a) => inWindow(a, now));
  if (current.length === 0) return deny(`the authorization covering target "${target}" is outside its permitted time window`);

  // 4) ...and ARMED (off by default).
  const armed = current.filter((a) => isArmed(a, now));
  if (armed.length === 0) return deny(`the authorization covering target "${target}" is not armed (arm it for the engagement first; testing is off by default)`);

  // 5) ...and the environment is permitted: staging is always allowed; production needs a
  //    production authorization.
  const envOk = armed.filter((a) => environment === "staging" || a.environment === "production");
  if (envOk.length === 0) return deny(`target "${target}" is in the production environment but the armed authorization permits staging only (production requires an explicit production authorization)`);

  // 6) The HIGHEST-instability capabilities (adversary emulation and exploit validation) are held to a
  //    harder bar than any other test type:
  //    (a) STAGING-ONLY: REFUSED on a production target EVEN WITH a production authorization (they can
  //        crash or corrupt the target; they run on staging only); and
  //    (b) they require an explicit INSTABILITY ACKNOWLEDGMENT recorded on the covering authorization.
  const eligible = HIGH_INSTABILITY_TEST_TYPES.has(testType)
    ? (() => {
        const label = testType === EXPLOIT_VALIDATION_TEST_TYPE ? "exploit validation" : "adversary emulation";
        return { label, list: envOk.filter((a) => a.instabilityAck === true) };
      })()
    : { label: "", list: envOk };
  if (HIGH_INSTABILITY_TEST_TYPES.has(testType)) {
    if (environment === "production") return deny(`${eligible.label} is staging-only and is refused on a production target even with a production authorization (it is among the highest-instability capabilities)`);
    if (eligible.list.length === 0) return deny(`the authorization covering target "${target}" has no recorded instability acknowledgment, which ${eligible.label} requires (it can be disruptive; acknowledge instability on the signed scope first)`);
  }

  // 7) GOVERNOR LIMITS + HALT: among the eligible authorizations, an engagement that is anomaly-halted
  //    or over a per-engagement cap (action / blast-radius target / rate) is refused. Pick the first
  //    eligible authorization that is neither halted nor over a cap; if none, deny with the governor's
  //    reason. This only ever RESTRICTS: a halted or capped engagement denies, it never allows more.
  let governorReason = "";
  for (const a of eligible.list) {
    if (a.haltedAt) { governorReason = `the engagement (authorization ${a.id}) is halted: ${a.haltedReason ?? "an anomaly was detected"}`; continue; }
    const capReason = await governorCapDenial(orgId, a, target);
    if (capReason) { governorReason = capReason; continue; }
    return allow(a.id);
  }
  return deny(governorReason || `no eligible authorization for target "${target}" passed the governor`);
}

// ---- dashboard / UI listing -------------------------------------------------------------------

export type ActiveTestAuthorizationRow = {
  id: string;
  clientId: string | null;
  clientName: string | null;
  owned: boolean;
  engagementRef: string;
  targetHosts: string[];
  targetDomains: string[];
  testTypes: string[];
  intensity: string;
  environment: string;
  startsAt: Date;
  expiresAt: Date;
  authorizedBy: string;
  aupProvider: string | null;
  aupAttestedBy: string | null;
  // The effective state across the two-party flow, the clock and arming.
  status: "awaiting_client" | "awaiting_estate" | "active" | "armed" | "expired" | "rejected" | "revoked";
  armed: boolean;
  armedBy: string | null;
  armExpiresAt: Date | null;
  clientSignedBy: string | null;
  countersignedBy: string | null;
  rejectedReason: string | null;
  consentVersion: string | null;
  instabilityAck: boolean;
  instabilityAckBy: string | null;
  hasExecutedAgreement: boolean;
  signLinkActive: boolean;
  inWindow: boolean;
};

export async function activeTestAuthorizationsForScope(orgId: string, scope: ActiveScope, now: Date = new Date()): Promise<ActiveTestAuthorizationRow[]> {
  const auths = await prisma.activeTestAuthorization.findMany({
    where: { orgId, ...(scope.kind === "client" ? { clientId: scope.clientId } : {}) },
    orderBy: [{ status: "asc" }, { createdAt: "desc" }],
    select: { id: true, clientId: true, owned: true, engagementRef: true, targetHosts: true, targetDomains: true, testTypes: true, intensity: true, environment: true, startsAt: true, expiresAt: true, authorizedBy: true, aupProvider: true, aupAttestedBy: true, status: true, armedAt: true, armedBy: true, armExpiresAt: true, clientSignedBy: true, countersignedBy: true, rejectedReason: true, consentVersion: true, instabilityAck: true, instabilityAckBy: true, executedAgreementAt: true, signLinkTokenHash: true, signLinkExpiresAt: true },
  });
  const clientIds = [...new Set(auths.map((a) => a.clientId).filter((c): c is string => Boolean(c)))];
  const clients = clientIds.length ? await prisma.client.findMany({ where: { orgId, id: { in: clientIds } }, select: { id: true, name: true } }) : [];
  const nameById = new Map(clients.map((c) => [c.id, c.name]));
  return auths.map((a) => {
    const armed = isArmed(a, now);
    let status: ActiveTestAuthorizationRow["status"];
    if (a.status === "revoked") status = "revoked";
    else if (a.status === "rejected") status = "rejected";
    else if (a.status === "draft") status = "awaiting_client";
    else if (a.status === "client_signed") status = "awaiting_estate";
    else if (a.expiresAt.getTime() <= now.getTime()) status = "expired";
    else if (armed) status = "armed";
    else status = "active";
    return {
      id: a.id,
      clientId: a.clientId,
      clientName: a.clientId ? nameById.get(a.clientId) ?? null : null,
      owned: a.owned,
      engagementRef: a.engagementRef,
      targetHosts: a.targetHosts,
      targetDomains: a.targetDomains,
      testTypes: a.testTypes,
      intensity: a.intensity,
      environment: a.environment,
      startsAt: a.startsAt,
      expiresAt: a.expiresAt,
      authorizedBy: a.authorizedBy,
      aupProvider: a.aupProvider,
      aupAttestedBy: a.aupAttestedBy,
      status,
      armed,
      armedBy: a.armedBy,
      armExpiresAt: a.armExpiresAt,
      clientSignedBy: a.clientSignedBy,
      countersignedBy: a.countersignedBy,
      rejectedReason: a.rejectedReason,
      consentVersion: a.consentVersion,
      instabilityAck: a.instabilityAck,
      instabilityAckBy: a.instabilityAckBy,
      hasExecutedAgreement: a.executedAgreementAt != null,
      signLinkActive: a.status === "draft" && a.signLinkTokenHash != null && (a.signLinkExpiresAt == null || a.signLinkExpiresAt.getTime() > now.getTime()),
      inWindow: inWindow(a, now),
    };
  });
}

// The recent Layer 3 audit trail for the org, for the control surface.
export async function activeTestAuditForOrg(orgId: string, limit = 40) {
  return prisma.auditEvent.findMany({
    where: { orgId, action: { startsWith: "active-test." } },
    orderBy: { createdAt: "desc" },
    take: limit,
    select: { id: true, action: true, actorType: true, actorId: true, entityId: true, after: true, createdAt: true },
  });
}
