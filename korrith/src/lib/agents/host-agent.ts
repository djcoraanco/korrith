import { createHash, createPublicKey, randomBytes, verify as cryptoVerify, timingSafeEqual } from "node:crypto";

import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";
import type { ActiveScope } from "@/lib/profile";
import { CONSENT_TEMPLATE, consentContentHash, renderExecutedAgreementHtml, agreementBodyView, type AgreementBodyView } from "@/lib/agents/authorization-agreement";
import { htmlToPdf } from "@/lib/report/pdf";
import { reconcileAgentEvidenceFindings } from "@/lib/agents/host-agent-findings";

/*
 * Host-agent control plane, Phase 0: the trust root for every future host-internal
 * agent. Security-first and read-only. There is no Go binary yet; the gate exercises
 * the full path with a mock agent.
 *
 * Trust model (v1): an agent is enrolled per host via a one-time, short-lived token,
 * which binds it to a client and an authorized capability scope and registers its
 * public key. The agent then authenticates each evidence post with a per-agent scoped
 * credential AND signs the payload end to end against its registered key. We store only
 * the public key and a hashed credential reference, never a plaintext secret. Full
 * mutual TLS is a later channel-hardening step, not required here.
 *
 * Honest states: a host-internal capability flips live for a host ONLY when fresh signed
 * evidence exists inside the freshness window; it reads roadmap until an agent is
 * enrolled for that client, and unavailable (never clean) when an enrolled agent has
 * gone silent past the window. Nothing is ever a fabricated live read.
 */

// The host-internal capabilities a host agent may report (the authorized capability
// set an enrollment may scope down). These are exactly the host-gated coverage ids; an
// outside-in capability is never reported by an agent (it is assessed from the domain).
export const HOST_AGENT_CAPABILITIES = [
  "vuln-scan",
  "secret-scan",
  "sbom",
  "sast",
  "config-posture",
  "crowdsec",
  "backup-verify",
  "identity-access",
  "os-patch",
  "host-malware",
  // Process/execution anomaly (host-compromise S3): a webshell-pattern scan of web-writable dirs plus a
  // listening-port/process snapshot matched against a conservative known-bad list (no baseline-diff). Linux
  // host-shell reader; the webshell sub-signal is conditional on a configured web-writable directory.
  "process-anomaly",
  // App-level (the WordPress plugin form factor): an authoritative inside-WordPress component
  // inventory, distinct from the outside-in cms-scan fingerprint. Reported by the plugin, not
  // the host-shell agent.
  "cms-inventory",
  // App-level WordPress file-integrity: modified core and plugin files (hash against expected
  // baselines) as a tamper or injection indicator. Its own capability so it can be authorized
  // and scoped distinctly; reported by the WordPress plugin (Phase 3b).
  "file-integrity",
  // Windows / Active Directory host posture (the Windows/AD agent form factor): a Windows host
  // security baseline (patch level, exposed services, config baseline) and Active Directory posture
  // (privileged-account counts, stale accounts, password/MFA policy, risky delegation), at role /
  // count / metadata level only. Reported by the read-only Windows/AD host agent.
  "windows-host-posture",
  "ad-posture",
] as const;

// The host-posture readers the agent SHIPS today, and the class of each: a "universal"
// reader runs on any host; a "present-only" reader ships its signal where the tool is
// installed and reads honest-unavailable otherwise. The remaining HOST_AGENT_CAPABILITIES are
// control-plane authorized but not yet shipped by the agent, so they read the honest roadmap
// state until a reader lands. This is the single source the scope picker and the guides read.
export type HostAgentReaderKind = "universal" | "present-only" | "app-level";
export const HOST_AGENT_READERS: Record<string, HostAgentReaderKind> = {
  "os-patch": "universal",
  "config-posture": "universal",
  "identity-access": "universal",
  "host-malware": "present-only",
  "crowdsec": "present-only",
  "process-anomaly": "universal",
};

// The readers the WordPress plugin form factor ships (app-level, for no-shell clients). The
// plugin reads WordPress state from inside the CMS rather than the host shell. Phase 3b adds the
// deeper app-level readers; identity-access and config-posture are also shipped by the WordPress
// plugin as app-level sources (they keep their universal server-reader kind in the merged map,
// since the host-shell agent ships them too), while file-integrity is WordPress-app-level here.
export const HOST_AGENT_WP_READERS: Record<string, HostAgentReaderKind> = {
  "cms-inventory": "app-level",
  "file-integrity": "app-level",
};

// The readers the Windows / Active Directory agent form factor ships. The Windows/AD agent reads
// the Windows host security baseline and the Active Directory posture (present-only: the AD reader
// reads honest-unavailable on a member server that is not a domain controller), and it also ships
// the universal identity-access and config-posture readers (feeding identity-access the Windows/AD
// identity signals exactly like the Linux agent feeds them). Read-only throughout.
export const HOST_AGENT_WINDOWS_READERS: Record<string, HostAgentReaderKind> = {
  "windows-host-posture": "present-only",
  "ad-posture": "present-only",
  "identity-access": "universal",
  "config-posture": "universal",
};

// Every reader the form factors ship, for the scope picker and the guides. The host-shell agent
// ships HOST_AGENT_READERS; the WordPress plugin ships HOST_AGENT_WP_READERS; the Windows/AD agent
// ships HOST_AGENT_WINDOWS_READERS.
export const HOST_AGENT_ALL_READERS: Record<string, HostAgentReaderKind> = { ...HOST_AGENT_READERS, ...HOST_AGENT_WP_READERS, ...HOST_AGENT_WINDOWS_READERS };

// A signed evidence payload is accepted only if it was issued within this window
// (replay/expiry guard), and a capability reads live only while evidence is this fresh.
export const HOST_AGENT_FRESHNESS_MS = 15 * 60 * 1000; // 15 minutes
// An enrollment token is single-use and expires this fast.
export const ENROLLMENT_TOKEN_TTL_MS = 15 * 60 * 1000; // 15 minutes
// A client signing link is single-use and expires this fast (long enough for the client to
// review and e-sign, short enough that a stale link is dead). Re-issuable after a rejection.
export const SIGN_LINK_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
// A signed payload's own timestamp must be no older than this when it arrives.
export const EVIDENCE_MAX_AGE_MS = 5 * 60 * 1000; // 5 minutes

// ---- crypto helpers --------------------------------------------------------

function sha256Hex(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}
// The stored credential/token reference is a hash, never the secret itself.
export function hashCredential(secret: string): string {
  return sha256Hex(`host-agent-credential:${secret}`);
}
export function hashEnrollmentToken(token: string): string {
  return sha256Hex(`host-agent-enrollment:${token}`);
}
// The client signing-link token: only its hash is stored, never the token itself.
export function hashSignLinkToken(token: string): string {
  return sha256Hex(`host-agent-signlink:${token}`);
}

// Timing-safe comparison of two equal-length hex digests.
function safeEqualHex(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

// A stable, deterministic serialization (sorted keys) so the agent and the server sign
// and verify the exact same bytes regardless of key order.
export function stableStringify(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v ?? null);
  if (Array.isArray(v)) return `[${v.map(stableStringify).join(",")}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o).sort().map((k) => `${JSON.stringify(k)}:${stableStringify(o[k])}`).join(",")}}`;
}

export type EvidenceCore = {
  capability: string;
  clientId: string | null;
  host: string;
  nonce: string;
  issuedAt: string;
  payload: unknown;
};

// The exact bytes signed by the agent and verified by the server.
export function evidenceMessage(core: EvidenceCore): string {
  return stableStringify(core);
}

// True only when the signature verifies against the agent's registered Ed25519 key.
export function verifyEvidenceSignature(publicKeyPem: string, core: EvidenceCore, signatureB64: string): boolean {
  try {
    const sig = Buffer.from(signatureB64, "base64");
    if (sig.length === 0) return false;
    return cryptoVerify(null, Buffer.from(evidenceMessage(core)), publicKeyPem, sig);
  } catch {
    return false;
  }
}

// A registered public key must be a real Ed25519 SPKI public key (no other type, no
// private key material).
export function isValidAgentPublicKey(pem: string): boolean {
  try {
    const key = createPublicKey(pem);
    return key.asymmetricKeyType === "ed25519" && key.type === "public";
  } catch {
    return false;
  }
}

// ---- PII minimization (enforced at ingest) ---------------------------------

const EMAIL_RE = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i;
// Named-account fields (PII) plus credential-material fields. A Windows/AD agent must never carry a
// password or a hash (NT/LM/Kerberos), so these field names are forbidden in the evidence payload
// outright (counts and metadata only).
const ACCOUNT_FIELD_RE = /^(email|username|userName|user_name|fullName|full_name|displayName|display_name|givenName|surname|phone|ssn|password|passwordHash|password_hash|pwd|hash|ntHash|nt_hash|lmHash|lm_hash|ntlm|krbHash|secret|token|privateKey|private_key)$/i;

// The host-agent PII rule: privileged accounts may be reported at role and count level;
// end-user accounts only in aggregate. So no payload may carry an email address, a named
// account field, or an array of per-account records (named individuals). Deterministic.
export function evidencePiiViolation(payload: unknown): string | null {
  const visit = (v: unknown, path: string): string | null => {
    if (v == null) return null;
    if (typeof v === "string") return EMAIL_RE.test(v) ? `an email address at ${path || "payload"}` : null;
    if (typeof v !== "object") return null;
    if (Array.isArray(v)) {
      // An array of OBJECTS is treated as per-account records (named individuals); only
      // aggregate counts (numbers/strings) are allowed in a list.
      if (v.some((e) => e != null && typeof e === "object")) return `a list of per-account records at ${path || "payload"} (use aggregate counts, not named accounts)`;
      for (let i = 0; i < v.length; i++) {
        const r = visit(v[i], `${path}[${i}]`);
        if (r) return r;
      }
      return null;
    }
    const o = v as Record<string, unknown>;
    for (const k of Object.keys(o)) {
      if (ACCOUNT_FIELD_RE.test(k) && typeof o[k] === "string") return `a named-account field "${k}" at ${path || "payload"}`;
      const r = visit(o[k], path ? `${path}.${k}` : k);
      if (r) return r;
    }
    return null;
  };
  return visit(payload, "");
}

// ---- enrollment ------------------------------------------------------------

type Now = { now?: Date };

export type EnrollmentTokenInput = { clientId: string | null; host: string; capabilities: string[]; createdBy?: string | null };

// ---- scope authorization (the client-host gate) ----------------------------

export type HostAuthorizationInput = {
  clientId: string;
  engagementRef: string; // the SOW / engagement reference (no secrets)
  hosts: string[];
  capabilities: string[];
  authorizedBy: string; // the operator-side signatory who drafts the authorization (name / title)
  startsAt: Date;
  expiresAt: Date;
  createdBy?: string | null;
};

// Issue (or re-issue) a single-use, expiring client signing link for an authorization, returning
// the plaintext token ONCE (only its hash is stored). Used at draft time and to restart after a
// rejection. Resets the authorization to draft and clears any prior client signature, so a fresh
// link always asks for a fresh signature. Audited.
async function issueSignLink(authId: string, orgId: string, now: Date, actorId: string | null): Promise<{ token: string; expiresAt: Date }> {
  const token = `ksal_${randomBytes(24).toString("hex")}`;
  const expiresAt = new Date(now.getTime() + SIGN_LINK_TTL_MS);
  await prisma.hostAgentAuthorization.update({
    where: { id: authId },
    data: {
      status: "draft",
      signLinkTokenHash: hashSignLinkToken(token),
      signLinkIssuedAt: now,
      signLinkExpiresAt: expiresAt,
      // A new link supersedes any prior signature: the client must e-sign the link that is live.
      clientSignedBy: null,
      clientSignedTitle: null,
      clientSignedAt: null,
      clientSignMeta: undefined,
      acknowledgedBy: "",
      rejectedReason: null,
      rejectedAt: null,
    },
  });
  await recordAudit({ orgId, actorType: "user", actorId, action: "host-agent.authorization.link_issued", entityType: "host-agent-authorization", entityId: authId, after: { signLinkExpiresAt: expiresAt.toISOString() } });
  return { token, expiresAt };
}

// Draft a per-client, per-host scope authorization and issue the first client signing link. The
// capability scope is constrained to the catalog; the hosts are de-duplicated. The authorization
// starts in DRAFT (awaiting the client's e-signature) and the plaintext signing token is returned
// ONCE (only its hash is stored). No secrets and no end-user PII beyond the operator signatory's
// name / title. Audited (drafted, then link issued).
export async function createHostAuthorization(orgId: string, input: HostAuthorizationInput, opts: Now = {}): Promise<{ id: string; signToken: string; signLinkExpiresAt: Date }> {
  const now = opts.now ?? new Date();
  const caps = input.capabilities.filter((c) => (HOST_AGENT_CAPABILITIES as readonly string[]).includes(c));
  const hosts = [...new Set(input.hosts.map((h) => h.trim()).filter(Boolean))];
  if (!input.clientId) throw new Error("a client is required for a scope authorization (the estate is the owned-asset path)");
  if (hosts.length === 0) throw new Error("at least one authorized host is required");
  if (caps.length === 0) throw new Error("at least one authorized capability is required");
  if (!input.authorizedBy.trim()) throw new Error("the operator signatory (authorized by) is required");
  if (!(input.expiresAt.getTime() > input.startsAt.getTime())) throw new Error("the authorization expiry must be after its start");
  const rec = await prisma.hostAgentAuthorization.create({
    data: {
      orgId,
      clientId: input.clientId,
      owned: false,
      engagementRef: input.engagementRef.trim(),
      hosts,
      capabilities: caps,
      authorizedBy: input.authorizedBy.trim(),
      acknowledgedBy: "", // the client name is mirrored here on e-signature, not entered now
      startsAt: input.startsAt,
      expiresAt: input.expiresAt,
      status: "draft",
      createdBy: input.createdBy ?? null,
    },
  });
  await recordAudit({ orgId, actorType: "user", actorId: input.createdBy ?? null, action: "host-agent.authorization.drafted", entityType: "host-agent-authorization", entityId: rec.id, after: { clientId: input.clientId, hosts, capabilities: caps, engagementRef: rec.engagementRef, startsAt: input.startsAt.toISOString(), expiresAt: input.expiresAt.toISOString(), authorizedBy: rec.authorizedBy } });
  const link = await issueSignLink(rec.id, orgId, now, input.createdBy ?? null);
  return { id: rec.id, signToken: link.token, signLinkExpiresAt: link.expiresAt };
}

// Re-issue a client signing link for an authorization that is awaiting signature or was rejected
// (operator only, by caller). Refused once the client has signed and the estate has countersigned
// (an active authorization is not re-opened by a new link; revoke it instead). Returns the token
// ONCE. Boundary note: caller scopes by orgId.
export async function issueSigningLink(orgId: string, authId: string, opts: Now & { actorId?: string | null } = {}): Promise<{ ok: true; signToken: string; signLinkExpiresAt: Date } | { ok: false; reason: string }> {
  const now = opts.now ?? new Date();
  const auth = await prisma.hostAgentAuthorization.findFirst({ where: { id: authId, orgId } });
  if (!auth) return { ok: false, reason: "authorization not found" };
  if (auth.status === "active") return { ok: false, reason: "this authorization is already active (client-signed and countersigned); revoke it to issue a new one" };
  if (auth.status === "revoked") return { ok: false, reason: "this authorization is revoked; draft a new one" };
  const link = await issueSignLink(auth.id, orgId, now, opts.actorId ?? null);
  return { ok: true, signToken: link.token, signLinkExpiresAt: link.expiresAt };
}

// The CLIENT-BOUNDARY-SAFE, read-only view a client sees on their signing link: exactly what they
// are authorizing and nothing else. It never exposes the estate or another client, no secrets, no
// PII. The plain-language capability labels describe the read-only, outbound-only, PII-safe agent.
export type SigningView = {
  clientName: string;
  engagementRef: string;
  hosts: string[];
  capabilities: { id: string; label: string }[];
  startsAt: Date;
  expiresAt: Date;
  authorizedBy: string; // the operator signatory who drafted it
  signLinkExpiresAt: Date | null;
  // The versioned consent the client must acknowledge before signing (the online consent gate).
  consent: { version: string; text: string; hash: string };
  // The FULL agreement body the client can read before signing: the same versioned template and
  // Schedule A that render into the executed PDF, so the client reads exactly what they sign.
  agreement: AgreementBodyView;
};
export type SigningLookup =
  | { ok: true; view: SigningView }
  | { ok: false; reason: string; state: "not_found" | "expired" | "already_signed" | "rejected" | "revoked" };

// Plain-language label for a capability, for the client-facing signing surface (no jargon).
const CAPABILITY_PLAIN: Record<string, string> = {
  "vuln-scan": "Vulnerability posture (read-only)",
  "secret-scan": "Exposed-secret detection (read-only)",
  "sbom": "Software bill of materials (read-only)",
  "sast": "Source security analysis (read-only)",
  "config-posture": "Security configuration posture (read-only)",
  "crowdsec": "Runtime intrusion signal (read-only)",
  "backup-verify": "Backup and recovery assurance (read-only)",
  "identity-access": "Identity and access posture, counts and roles only (read-only)",
  "os-patch": "Operating-system patch posture (read-only)",
  "host-malware": "Host malware defence status (read-only)",
  "process-anomaly": "Process and web-writable-directory anomaly: webshell patterns and known-bad ports/processes, basenames and counts only (read-only)",
  "cms-inventory": "WordPress component inventory, versions and counts only (read-only)",
  "file-integrity": "File-integrity: modified core and plugin files, paths and counts only (read-only)",
};
export function capabilityPlainLabel(cap: string): string {
  return CAPABILITY_PLAIN[cap] ?? cap;
}

async function clientNameFor(orgId: string, clientId: string): Promise<string> {
  const c = await prisma.client.findFirst({ where: { id: clientId, orgId }, select: { name: true } });
  return c?.name ?? "your organization";
}
async function orgNameFor(orgId: string): Promise<string> {
  const o = await prisma.org.findUnique({ where: { id: orgId }, select: { name: true } });
  return o?.name ?? "Korrith";
}
// Build the full agreement body view from an authorization, for the signing page (the same template
// and Schedule A the executed PDF renders, so the client reads exactly what they sign).
function buildAgreementView(operatorOrgName: string, clientName: string, auth: { engagementRef: string; hosts: string[]; capabilities: string[]; startsAt: Date; expiresAt: Date; authorizedBy: string }): AgreementBodyView {
  return agreementBodyView({ operatorOrgName, clientName, engagementRef: auth.engagementRef, hosts: auth.hosts, capabilities: auth.capabilities, startsAt: auth.startsAt, expiresAt: auth.expiresAt, authorizedBy: auth.authorizedBy });
}

// Resolve a signing link to its boundary-safe view, or an honest unavailable state. Only a DRAFT
// authorization with a live (unexpired) link can be signed; a consumed, expired, rejected or
// already-signed link reads its honest state and cannot be signed.
export async function getAuthorizationForSigning(token: string, now: Date = new Date()): Promise<SigningLookup> {
  if (!token) return { ok: false, reason: "this signing link is not recognized", state: "not_found" };
  const auth = await prisma.hostAgentAuthorization.findUnique({ where: { signLinkTokenHash: hashSignLinkToken(token) } });
  if (!auth) return { ok: false, reason: "this signing link is not recognized, or it has already been used", state: "not_found" };
  if (auth.status === "revoked") return { ok: false, reason: "this authorization has been revoked", state: "revoked" };
  if (auth.status === "rejected") return { ok: false, reason: "this authorization was not approved in review; your contact will send a new signing link if it is reissued", state: "rejected" };
  if (auth.status === "client_signed" || auth.status === "active") return { ok: false, reason: "this authorization has already been signed; no further action is needed", state: "already_signed" };
  if (auth.signLinkExpiresAt && auth.signLinkExpiresAt.getTime() <= now.getTime()) return { ok: false, reason: "this signing link has expired; your contact can issue a new one", state: "expired" };
  const clientName = await clientNameFor(auth.orgId, auth.clientId);
  const operatorOrgName = await orgNameFor(auth.orgId);
  const view: SigningView = {
    clientName,
    engagementRef: auth.engagementRef,
    hosts: auth.hosts,
    capabilities: auth.capabilities.map((c) => ({ id: c, label: capabilityPlainLabel(c) })),
    startsAt: auth.startsAt,
    expiresAt: auth.expiresAt,
    authorizedBy: auth.authorizedBy,
    signLinkExpiresAt: auth.signLinkExpiresAt,
    consent: { version: CONSENT_TEMPLATE.version, text: CONSENT_TEMPLATE.text, hash: consentContentHash() },
    agreement: buildAgreementView(operatorOrgName, clientName, auth),
  };
  return { ok: true, view };
}

export type ClientSignInput = {
  name: string;
  title: string;
  // The online consent gate: the client must acknowledge the versioned consent before signing. The
  // version and hash they acknowledged are recorded and must match the current consent.
  consentAck: boolean;
  consentVersion: string;
  consentHash: string;
  meta?: { ip?: string | null; userAgent?: string | null };
};
export type ClientSignResult = { ok: true; view: SigningView } | { ok: false; reason: string };

// The PII rule on the signing surface: the signatory provides a name and a title only, nothing
// more. An email, phone, or other identifier in either field is refused (request metadata is
// captured separately as e-signature provenance, not as signatory PII).
function signatoryFieldViolation(value: string): string | null {
  if (EMAIL_RE.test(value)) return "an email address";
  if (/\+?\d[\d\s().-]{6,}\d/.test(value)) return "a phone number";
  return null;
}

// The client e-signs via the link (no login): name and title only. Single-use (the link is
// consumed atomically), unexpired, and only from DRAFT. Moves the authorization to client_signed
// (awaiting estate review). Records the signature, timestamp and request metadata. Audited with
// the signatory name and title only.
export async function clientSignAuthorization(token: string, input: ClientSignInput, opts: Now = {}): Promise<ClientSignResult> {
  const now = opts.now ?? new Date();
  const name = input.name.trim();
  const title = input.title.trim();
  if (!name) return { ok: false, reason: "your full name is required to sign" };
  if (!title) return { ok: false, reason: "your title is required to sign" };
  const nv = signatoryFieldViolation(name) ?? signatoryFieldViolation(title);
  if (nv) return { ok: false, reason: `please enter your name and title only (we cannot accept ${nv} here)` };

  // The online consent gate: e-sign is refused unless the client acknowledged the CURRENT versioned
  // consent. The version and content hash must match exactly, so a signature can never be recorded
  // against stale or unseen consent wording.
  const currentHash = consentContentHash();
  if (!input.consentAck) return { ok: false, reason: "you must acknowledge the authorization consent before signing" };
  if (input.consentVersion !== CONSENT_TEMPLATE.version || input.consentHash !== currentHash) {
    return { ok: false, reason: "the consent has been updated; please reload this page and review the current consent before signing" };
  }

  const auth = await prisma.hostAgentAuthorization.findUnique({ where: { signLinkTokenHash: hashSignLinkToken(token) } });
  if (!auth) return { ok: false, reason: "this signing link is not recognized, or it has already been used" };
  if (auth.status !== "draft") return { ok: false, reason: "this authorization can no longer be signed from this link" };
  if (auth.signLinkExpiresAt && auth.signLinkExpiresAt.getTime() <= now.getTime()) return { ok: false, reason: "this signing link has expired; your contact can issue a new one" };

  // Single-use: claim the link atomically. Consuming the hash makes the link dead immediately, so
  // it cannot be replayed and the same token never resolves again. The consent acknowledgment, its
  // version and content hash, and the request metadata are recorded with the signature.
  const claimed = await prisma.hostAgentAuthorization.updateMany({
    where: { id: auth.id, status: "draft", signLinkTokenHash: auth.signLinkTokenHash },
    data: {
      status: "client_signed",
      clientSignedBy: name,
      clientSignedTitle: title,
      clientSignedAt: now,
      clientSignMeta: { ip: input.meta?.ip ?? null, userAgent: input.meta?.userAgent ?? null, signedAt: now.toISOString() },
      acknowledgedBy: name, // mirror the client signatory name for display continuity
      consentVersion: CONSENT_TEMPLATE.version,
      consentHash: currentHash,
      consentAckAt: now,
      signLinkTokenHash: null, // consume the single-use link
      signLinkExpiresAt: null,
    },
  });
  if (claimed.count !== 1) return { ok: false, reason: "this signing link has already been used" };
  // Audit the consent acknowledgment (version and hash) and the signature, both with the signatory.
  await recordAudit({ orgId: auth.orgId, actorType: "user", actorId: null, action: "host-agent.authorization.consent_acknowledged", entityType: "host-agent-authorization", entityId: auth.id, after: { consentVersion: CONSENT_TEMPLATE.version, consentHash: currentHash, consentAckAt: now.toISOString(), by: name } });
  await recordAudit({ orgId: auth.orgId, actorType: "user", actorId: null, action: "host-agent.authorization.client_signed", entityType: "host-agent-authorization", entityId: auth.id, after: { clientSignedBy: name, clientSignedTitle: title, clientSignedAt: now.toISOString(), consentVersion: CONSENT_TEMPLATE.version, consentHash: currentHash } });
  const clientName = await clientNameFor(auth.orgId, auth.clientId);
  const view: SigningView = {
    clientName,
    engagementRef: auth.engagementRef,
    hosts: auth.hosts,
    capabilities: auth.capabilities.map((c) => ({ id: c, label: capabilityPlainLabel(c) })),
    startsAt: auth.startsAt,
    expiresAt: auth.expiresAt,
    authorizedBy: auth.authorizedBy,
    signLinkExpiresAt: null,
    consent: { version: CONSENT_TEMPLATE.version, text: CONSENT_TEMPLATE.text, hash: currentHash },
    agreement: buildAgreementView(await orgNameFor(auth.orgId), clientName, auth),
  };
  return { ok: true, view };
}

// Estate review, countersign: only a client_signed authorization can be countersigned, which moves
// it to ACTIVE, the only state that gates enrollment open. Audited with the countersignatory.
export async function countersignAuthorization(orgId: string, authId: string, input: { countersignedBy: string }, opts: Now = {}): Promise<{ ok: boolean; reason: string }> {
  const now = opts.now ?? new Date();
  const by = input.countersignedBy.trim();
  if (!by) return { ok: false, reason: "the estate countersignatory (name / title) is required" };
  const auth = await prisma.hostAgentAuthorization.findFirst({ where: { id: authId, orgId } });
  if (!auth) return { ok: false, reason: "authorization not found" };
  if (auth.status !== "client_signed") return { ok: false, reason: "only a client-signed authorization can be countersigned" };
  if (!auth.clientSignedBy || !auth.clientSignedTitle || !auth.clientSignedAt || !auth.consentVersion || !auth.consentHash || !auth.consentAckAt) {
    return { ok: false, reason: "the client signature or consent record is incomplete; re-issue the signing link" };
  }

  // On countersign, GENERATE THE EXECUTED AGREEMENT as a stored PDF from the authorization record:
  // the agreement body, Schedule A populated from the record, both signatures, and the consent
  // version and hash. Generated before the status flips so an active authorization always has its
  // executed agreement on file (fails closed: no executed PDF, not active).
  const org = await prisma.org.findUnique({ where: { id: orgId }, select: { name: true } });
  const html = renderExecutedAgreementHtml({
    operatorOrgName: org?.name ?? "Korrith",
    clientName: await clientNameFor(orgId, auth.clientId),
    engagementRef: auth.engagementRef,
    hosts: auth.hosts,
    capabilities: auth.capabilities,
    startsAt: auth.startsAt,
    expiresAt: auth.expiresAt,
    authorizedBy: auth.authorizedBy,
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

  await prisma.hostAgentAuthorization.update({ where: { id: auth.id }, data: { status: "active", countersignedBy: by, countersignedAt: now, executedPdf: Buffer.from(pdf), executedAgreementAt: now } });
  await recordAudit({ orgId, actorType: "user", actorId: null, action: "host-agent.authorization.countersigned", entityType: "host-agent-authorization", entityId: auth.id, after: { countersignedBy: by, countersignedAt: now.toISOString(), consentVersion: auth.consentVersion, consentHash: auth.consentHash } });
  await recordAudit({ orgId, actorType: "user", actorId: null, action: "host-agent.authorization.executed_pdf_generated", entityType: "host-agent-authorization", entityId: auth.id, after: { executedAgreementAt: now.toISOString(), bytes: pdf.byteLength, consentVersion: auth.consentVersion, consentHash: auth.consentHash } });
  return { ok: true, reason: "Authorization countersigned and active, and the executed agreement PDF has been generated. Hosts it covers can now be enrolled within the authorized scope." };
}

// Fetch the stored executed agreement PDF for an authorization (operator scope only). Returns null
// if there is none yet (it is generated on countersign). Boundary: caller scopes by orgId.
export async function getExecutedAgreementPdf(orgId: string, authId: string): Promise<{ pdf: Buffer; engagementRef: string; clientName: string | null } | null> {
  const auth = await prisma.hostAgentAuthorization.findFirst({ where: { id: authId, orgId }, select: { executedPdf: true, engagementRef: true, clientId: true } });
  if (!auth || !auth.executedPdf) return null;
  const client = await prisma.client.findFirst({ where: { id: auth.clientId, orgId }, select: { name: true } });
  return { pdf: Buffer.from(auth.executedPdf), engagementRef: auth.engagementRef, clientName: client?.name ?? null };
}

// Estate review, reject: only a client_signed authorization can be rejected, which moves it to
// REJECTED (enrollment stays locked). The operator can re-issue a signing link to restart. Audited
// with the reason.
export async function rejectAuthorization(orgId: string, authId: string, input: { reason: string; actorId?: string | null }, opts: Now = {}): Promise<{ ok: boolean; reason: string }> {
  const now = opts.now ?? new Date();
  const why = input.reason.trim();
  if (!why) return { ok: false, reason: "a rejection reason is required" };
  const auth = await prisma.hostAgentAuthorization.findFirst({ where: { id: authId, orgId } });
  if (!auth) return { ok: false, reason: "authorization not found" };
  if (auth.status !== "client_signed") return { ok: false, reason: "only a client-signed authorization can be rejected in review" };
  await prisma.hostAgentAuthorization.update({ where: { id: auth.id }, data: { status: "rejected", rejectedReason: why, rejectedAt: now } });
  await recordAudit({ orgId, actorType: "user", actorId: input.actorId ?? null, action: "host-agent.authorization.rejected", entityType: "host-agent-authorization", entityId: auth.id, after: { rejectedReason: why, rejectedAt: now.toISOString() } });
  return { ok: true, reason: "Authorization rejected. Enrollment stays locked; re-issue a signing link to restart the two-party authorization." };
}

export type HostAuthDecision =
  | { ok: true; owned: boolean; authorizationId: string | null; scope: string[]; expiresAt: Date | null; reason: string }
  | { ok: false; reason: string };

// The authorization decision for a (client, host, capability scope). The estate (clientId
// null) is the OWNED-ASSET path: explicitly auto-authorized (owned: true), never an implicit
// bypass. A client host is authorized only by a CURRENT, valid authorization that covers the
// exact host AND whose authorized scope is a superset of the requested capabilities. Fails
// closed with a precise reason.
export async function authorizeHostEnrollment(orgId: string, clientId: string | null, host: string, capabilities: string[], now: Date = new Date()): Promise<HostAuthDecision> {
  if (clientId == null) {
    return { ok: true, owned: true, authorizationId: null, scope: capabilities, expiresAt: null, reason: "estate owned asset: the operator's own infrastructure is the owned-asset path, explicitly auto-authorized" };
  }
  // The two-party gate fails CLOSED: a client host is enrolled only by an ACTIVE authorization
  // (client-signed AND estate-countersigned) that is currently valid and a scope superset. When it
  // is not, the reason names the honest current state so the operator sees exactly what is missing.
  const all = await prisma.hostAgentAuthorization.findMany({ where: { orgId, clientId }, orderBy: { createdAt: "desc" } });
  const covering = all.filter((a) => a.hosts.includes(host) && a.status !== "revoked");
  if (covering.length === 0) return { ok: false, reason: `no signed scope authorization on record covers host "${host}" for this client; draft an authorization and have the client sign before enrolling` };
  const want = [...new Set(capabilities)];

  const active = covering.filter((a) => a.status === "active");
  if (active.length > 0) {
    const current = active.filter((a) => a.startsAt.getTime() <= now.getTime() && a.expiresAt.getTime() > now.getTime());
    if (current.length === 0) return { ok: false, reason: `the active scope authorization covering host "${host}" is not currently valid (outside its start or expiry window); renew it before enrolling` };
    for (const a of current) {
      if (want.every((c) => a.capabilities.includes(c))) {
        return { ok: true, owned: a.owned, authorizationId: a.id, scope: a.capabilities, expiresAt: a.expiresAt, reason: `authorized under ${a.engagementRef}` };
      }
    }
    const best = current[0];
    return { ok: false, reason: `the requested capability scope exceeds the authorized scope for host "${host}" (authorized: ${best.capabilities.join(", ") || "none"})` };
  }

  // No active authorization yet: report where in the two-party flow the most-advanced covering
  // authorization sits, so the lock state is honest (awaiting client signature / awaiting estate
  // review / rejected). Enrollment stays locked in every one of these states.
  const states = new Set(covering.map((a) => a.status));
  if (states.has("client_signed")) return { ok: false, reason: `the scope authorization covering host "${host}" is awaiting estate review: the client has e-signed, an operator must countersign before enrollment unlocks` };
  if (states.has("draft")) return { ok: false, reason: `the scope authorization covering host "${host}" is awaiting the client's signature: a signing link has been issued, enrollment unlocks once the client signs and the estate countersigns` };
  if (states.has("rejected")) return { ok: false, reason: `the scope authorization covering host "${host}" was rejected in estate review; re-issue a signing link to restart the two-party authorization` };
  return { ok: false, reason: `no active scope authorization covers host "${host}"` };
}

// Revoke a scope authorization: it immediately blocks new tokens, and every active agent under
// it (the same client on a covered host) is revoked through the Phase 0 revoke, so its
// credential is invalidated and its capabilities flip straight back to roadmap. Audited.
export async function revokeHostAuthorization(orgId: string, authId: string, opts: Now & { actorId?: string | null } = {}): Promise<boolean> {
  const now = opts.now ?? new Date();
  const auth = await prisma.hostAgentAuthorization.findFirst({ where: { id: authId, orgId } });
  if (!auth || auth.status === "revoked") return false;
  await prisma.hostAgentAuthorization.update({ where: { id: auth.id }, data: { status: "revoked", revokedAt: now } });
  const agents = await prisma.hostAgent.findMany({ where: { orgId, clientId: auth.clientId, host: { in: auth.hosts }, status: "active" }, select: { id: true } });
  for (const a of agents) await revokeAgent(orgId, a.id, { now, actorId: opts.actorId ?? null });
  await recordAudit({ orgId, actorType: "user", actorId: opts.actorId ?? null, action: "host-agent.authorization.revoked", entityType: "host-agent-authorization", entityId: auth.id, after: { clientId: auth.clientId, hosts: auth.hosts, revokedAgents: agents.length } });
  return true;
}

// ---- enrollment token (gated) ----------------------------------------------

// Issue a one-time, short-lived enrollment token bound to a client + host + capability
// scope. The plaintext token is returned ONCE; only its hash is stored. GATED: a client-owned
// host cannot be issued a token unless a current, valid scope authorization covers that exact
// host and the requested capability scope; the estate is the explicit owned-asset path. Fails
// closed (no authorization, no token).
export async function createEnrollmentToken(orgId: string, input: EnrollmentTokenInput, opts: Now = {}): Promise<{ token: string; id: string; expiresAt: Date }> {
  const now = opts.now ?? new Date();
  const caps = input.capabilities.filter((c) => (HOST_AGENT_CAPABILITIES as readonly string[]).includes(c));
  const decision = await authorizeHostEnrollment(orgId, input.clientId, input.host, caps, now);
  if (!decision.ok) throw new Error(decision.reason);
  const token = `kagt_${randomBytes(24).toString("hex")}`;
  const expiresAt = new Date(now.getTime() + ENROLLMENT_TOKEN_TTL_MS);
  const rec = await prisma.hostAgentEnrollmentToken.create({
    data: { orgId, clientId: input.clientId, host: input.host, capabilities: caps, tokenHash: hashEnrollmentToken(token), expiresAt, createdBy: input.createdBy ?? null },
  });
  await recordAudit({ orgId, actorType: "user", actorId: input.createdBy ?? null, action: "host-agent.token.created", entityType: "host-agent-token", entityId: rec.id, after: { host: input.host, clientId: input.clientId, capabilities: caps, expiresAt: expiresAt.toISOString() } });
  return { token, id: rec.id, expiresAt };
}

export type EnrollResult =
  | { ok: true; agentId: string; credential: string; clientId: string | null; host: string; capabilities: string[] }
  | { ok: false; reason: string };

// Enroll an agent: validate the one-time token (single-use, unexpired), register the
// agent's public key bound to the token's client + scope, and issue a per-agent scoped
// credential (returned once, stored only as a hash). No shared secret across agents.
export async function enrollAgent(input: { token: string; publicKey: string }, opts: Now = {}): Promise<EnrollResult> {
  const now = opts.now ?? new Date();
  if (!input.token) return { ok: false, reason: "enrollment token required" };
  if (!isValidAgentPublicKey(input.publicKey)) return { ok: false, reason: "a valid Ed25519 public key is required" };
  const tok = await prisma.hostAgentEnrollmentToken.findUnique({ where: { tokenHash: hashEnrollmentToken(input.token) } });
  if (!tok) return { ok: false, reason: "enrollment token not recognized" };
  if (tok.usedAt) return { ok: false, reason: "enrollment token already used" };
  if (tok.expiresAt.getTime() <= now.getTime()) return { ok: false, reason: "enrollment token expired" };

  // Single-use: claim the token atomically (no second enrollment from the same token).
  const claimed = await prisma.hostAgentEnrollmentToken.updateMany({ where: { id: tok.id, usedAt: null }, data: { usedAt: now } });
  if (claimed.count !== 1) return { ok: false, reason: "enrollment token already used" };

  const credential = `kagc_${randomBytes(24).toString("hex")}`;
  const agent = await prisma.hostAgent.create({
    data: { orgId: tok.orgId, clientId: tok.clientId, host: tok.host, publicKey: input.publicKey, credentialHash: hashCredential(credential), status: "active", capabilities: tok.capabilities, enrolledAt: now },
  });
  await prisma.hostAgentEnrollmentToken.update({ where: { id: tok.id }, data: { usedByAgentId: agent.id } });
  await recordAudit({ orgId: tok.orgId, actorType: "automation", actorId: agent.id, action: "host-agent.enrolled", entityType: "host-agent", entityId: agent.id, after: { host: tok.host, clientId: tok.clientId, capabilities: tok.capabilities } });
  return { ok: true, agentId: agent.id, credential, clientId: tok.clientId, host: tok.host, capabilities: tok.capabilities };
}

// ---- evidence ingest -------------------------------------------------------

export type IngestInput = {
  agentId: string;
  credential: string;
  capability: string;
  clientId: string | null;
  host: string;
  nonce: string;
  issuedAt: string; // ISO timestamp the agent signed
  payload: unknown;
  signature: string; // base64 Ed25519 signature over evidenceMessage(core)
};
export type IngestResult = { ok: true; evidenceId: string } | { ok: false; reason: string };

// Ingest one signed evidence payload. Authenticated per agent (credential), verified per
// payload (signature against the registered key), and rejected if unsigned, replayed,
// expired, out of authorized scope, or violating the PII rules. Read-only: it records
// minimized evidence and the agent's last-seen, nothing else.
// S1: authenticate an agent by (agentId, scoped credential) -- the SAME check ingestEvidence uses, factored
// out so the read-only wp-checksums proxy authenticates identically. Returns the active agent or a rejection
// reason (never partial: a missing agent, a revoked/pending one, or a bad credential all reject).
export async function authenticateAgent(agentId: string, credential: string): Promise<{ ok: true; agent: { id: string; orgId: string; clientId: string | null; host: string; capabilities: string[] } } | { ok: false; reason: string }> {
  const agent = await prisma.hostAgent.findUnique({ where: { id: agentId } });
  if (!agent) return { ok: false, reason: "agent not found" };
  if (agent.status !== "active") return { ok: false, reason: "agent is not active (revoked or pending)" };
  if (!credential || !safeEqualHex(hashCredential(credential), agent.credentialHash)) return { ok: false, reason: "agent credential rejected" };
  return { ok: true, agent: { id: agent.id, orgId: agent.orgId, clientId: agent.clientId, host: agent.host, capabilities: agent.capabilities } };
}

export async function ingestEvidence(input: IngestInput, opts: Now = {}): Promise<IngestResult> {
  const now = opts.now ?? new Date();
  const agent = await prisma.hostAgent.findUnique({ where: { id: input.agentId } });
  if (!agent) return { ok: false, reason: "agent not found" };
  if (agent.status !== "active") return { ok: false, reason: "agent is not active (revoked or pending)" };
  if (!input.credential || !safeEqualHex(hashCredential(input.credential), agent.credentialHash)) return { ok: false, reason: "agent credential rejected" };
  if (!input.signature) return { ok: false, reason: "unsigned evidence rejected" };

  const core: EvidenceCore = { capability: input.capability, clientId: input.clientId ?? null, host: input.host, nonce: input.nonce, issuedAt: input.issuedAt, payload: input.payload };
  if (!verifyEvidenceSignature(agent.publicKey, core, input.signature)) return { ok: false, reason: "signature does not verify against the agent's registered key" };

  // Authorized scope: the capability must be in the agent's grant, and the evidence must
  // be for the agent's own client + host binding.
  if (!agent.capabilities.includes(input.capability)) return { ok: false, reason: "capability is outside the agent's authorized scope" };
  if ((agent.clientId ?? null) !== (input.clientId ?? null) || agent.host !== input.host) return { ok: false, reason: "evidence scope does not match the agent binding" };

  // Freshness / expiry of the SIGNED timestamp (not a server clock the agent controls).
  const issued = new Date(input.issuedAt);
  if (Number.isNaN(issued.getTime())) return { ok: false, reason: "invalid issuedAt timestamp" };
  if (issued.getTime() - now.getTime() > 60_000) return { ok: false, reason: "issuedAt is in the future" };
  if (now.getTime() - issued.getTime() > EVIDENCE_MAX_AGE_MS) return { ok: false, reason: "evidence expired (issued outside the accept window)" };

  // PII minimization: privileged accounts at role/count level, end-users in aggregate only.
  const pii = evidencePiiViolation(input.payload);
  if (pii) return { ok: false, reason: `evidence violates PII minimization: ${pii}` };

  // Replay guard: the (agentId, nonce) pair is unique; a reused nonce is rejected. We
  // pre-check for a friendly rejection, and the unique constraint below is the
  // authoritative guard against a concurrent replay.
  const seen = await prisma.hostAgentEvidence.findUnique({ where: { agentId_nonce: { agentId: agent.id, nonce: input.nonce } }, select: { id: true } });
  if (seen) return { ok: false, reason: "replayed nonce rejected" };
  try {
    const ev = await prisma.hostAgentEvidence.create({
      data: { orgId: agent.orgId, agentId: agent.id, clientId: agent.clientId, host: agent.host, capability: input.capability, nonce: input.nonce, issuedAt: issued, payload: input.payload as object },
    });
    await prisma.hostAgent.update({ where: { id: agent.id }, data: { lastSeenAt: now } });
    await recordAudit({ orgId: agent.orgId, actorType: "automation", actorId: agent.id, action: "host-agent.evidence.ingested", entityType: "host-agent", entityId: agent.id, after: { capability: input.capability, nonce: input.nonce, evidenceId: ev.id } });
    // Turn this signed evidence into first-class scored findings in the unified set (the same
    // finding model as the estate's direct readers, attributed to the client). The evidence is the
    // source of truth and is already committed; a failure to derive findings never fails the
    // ingest. The estate owned-asset path (clientId null) derives no findings (direct reads stay
    // authoritative), so the estate's Layer 2 behaviour is preserved.
    try {
      await reconcileAgentEvidenceFindings(agent.orgId, { clientId: agent.clientId, host: agent.host, capability: input.capability, payload: input.payload }, { now });
    } catch {
      // The evidence stands; findings derivation is eventually consistent and re-runs on the next report.
    }
    return { ok: true, evidenceId: ev.id };
  } catch {
    return { ok: false, reason: "replayed nonce rejected" };
  }
}

// ---- revoke ----------------------------------------------------------------

// Revoke an agent: it immediately can no longer ingest (status revoked AND the stored
// credential hash is rotated so the old credential can never authenticate again), and
// its capabilities flip straight back to roadmap (coverage only flips live for an
// ACTIVE agent with fresh evidence).
export async function revokeAgent(orgId: string, agentId: string, opts: Now & { actorId?: string | null } = {}): Promise<boolean> {
  const now = opts.now ?? new Date();
  const agent = await prisma.hostAgent.findFirst({ where: { id: agentId, orgId } });
  if (!agent) return false;
  await prisma.hostAgent.update({ where: { id: agent.id }, data: { status: "revoked", revokedAt: now, credentialHash: hashCredential(`revoked_${randomBytes(16).toString("hex")}`) } });
  await recordAudit({ orgId, actorType: "user", actorId: opts.actorId ?? null, action: "host-agent.revoked", entityType: "host-agent", entityId: agent.id, after: { host: agent.host, clientId: agent.clientId } });
  return true;
}

// ---- coverage flip ---------------------------------------------------------

export type HostAgentCapState = { state: "live" | "unavailable"; note: string; host: string; lastEvidenceAt: Date | null };

// The per-capability host-agent state for a CLIENT (the coverage flip source). A
// capability is present in the map ONLY when an active agent for the client is
// authorized for it: live when fresh signed evidence is within the window, unavailable
// (never clean) when the enrolled agent has gone silent past it. A capability with no
// enrolled agent is simply absent, so the caller keeps the honest roadmap state.
export async function hostAgentCapabilityStatesForClient(orgId: string, clientId: string, now: Date = new Date()): Promise<Map<string, HostAgentCapState>> {
  const out = new Map<string, HostAgentCapState>();
  const agents = await prisma.hostAgent.findMany({ where: { orgId, clientId, status: "active" }, select: { id: true, host: true, capabilities: true, lastSeenAt: true } });
  if (agents.length === 0) return out;
  const since = new Date(now.getTime() - HOST_AGENT_FRESHNESS_MS);
  const fresh = await prisma.hostAgentEvidence.findMany({ where: { orgId, clientId, issuedAt: { gte: since } }, select: { capability: true, issuedAt: true }, orderBy: { issuedAt: "desc" } });
  const freshAt = new Map<string, Date>();
  for (const f of fresh) if (!freshAt.has(f.capability)) freshAt.set(f.capability, f.issuedAt);

  // A capability flips live only while a CURRENT scope authorization still covers the host and
  // the capability. If the authorization has lapsed (expired or been revoked) the reading is
  // unavailable, never a clean bill, even if the agent is still shipping fresh evidence.
  const auths = await prisma.hostAgentAuthorization.findMany({ where: { orgId, clientId, status: "active" }, select: { hosts: true, capabilities: true, startsAt: true, expiresAt: true } });
  const authorized = (host: string, cap: string): boolean => auths.some((a) => a.hosts.includes(host) && a.capabilities.includes(cap) && a.startsAt.getTime() <= now.getTime() && a.expiresAt.getTime() > now.getTime());

  for (const cap of HOST_AGENT_CAPABILITIES) {
    const agent = agents.find((a) => a.capabilities.includes(cap));
    if (!agent) continue; // no enrolled agent authorized for this capability: stays roadmap
    if (!authorized(agent.host, cap)) {
      out.set(cap, { state: "unavailable", note: `the scope authorization for host ${agent.host} has lapsed; no clean bill implied`, host: agent.host, lastEvidenceAt: agent.lastSeenAt });
      continue;
    }
    if (freshAt.has(cap)) out.set(cap, { state: "live", note: `live: signed agent evidence on host ${agent.host} under a current authorization`, host: agent.host, lastEvidenceAt: freshAt.get(cap)! });
    else out.set(cap, { state: "unavailable", note: `the enrolled agent on host ${agent.host} has gone silent past the freshness window; no clean bill implied`, host: agent.host, lastEvidenceAt: agent.lastSeenAt });
  }
  return out;
}

// ---- dashboard surface -----------------------------------------------------

// ---- client host-posture summary (the agent-fed mirror of the estate panel) ----

// The reader capabilities the agent reports, in display order, with their stable catalog name.
// The names mirror the capability catalog so the panel never drifts from what the agent ships.
const READER_NAMES: Record<string, string> = {
  "os-patch": "OS patch posture",
  "config-posture": "Configuration posture (CIS)",
  "identity-access": "Identity and access (with file-integrity)",
  "host-malware": "Host malware defence",
  "crowdsec": "Runtime intrusion (CrowdSec)",
};

export type HostAgentPostureState = "live" | "unavailable" | "roadmap";
export type HostAgentPostureRow = {
  capability: string;
  name: string;
  kind: HostAgentReaderKind;
  state: HostAgentPostureState;
  // The honest reading word from the latest signed evidence (clean, found, unavailable, stale)
  // or the honest control-plane state. PII-free: counts only, never a name, email or content.
  reading: string;
  summary: string;
  host: string | null;
  lastEvidenceAt: Date | null;
  fresh: boolean;
};

function payloadObj(v: unknown): Record<string, unknown> | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}
function numOf(v: unknown): number {
  return typeof v === "number" && Number.isFinite(v) ? v : 0;
}

// A short, PII-free summary of one capability's latest evidence payload: counts and the honest
// status only, never a name, email or file content (the agent already enforces this).
function readerSummary(capability: string, p: Record<string, unknown> | null): { status: string; summary: string } {
  const status = typeof p?.status === "string" ? (p.status as string) : "unavailable";
  const reason = typeof p?.reason === "string" ? (p.reason as string) : "";
  if (!p) return { status: "unavailable", summary: "no readable evidence" };
  if (status === "unavailable") return { status, summary: reason || "could not be read on the host" };
  if (status === "stale") return { status, summary: "the host scan is stale (no clean bill)" };
  switch (capability) {
    case "os-patch":
      return { status, summary: status === "found" ? `${numOf(p.updateCount)} security update(s) available` : "up to date" };
    case "config-posture":
      return { status, summary: status === "found" ? `${numOf(p.findingCount)} CIS finding(s)` : "configured securely" };
    case "identity-access": {
      const fim = payloadObj(p.fim);
      const fimState = typeof fim?.state === "string" ? (fim.state as string) : "baseline";
      return { status, summary: `${numOf(p.privilegedCount)} privileged accounts, ${numOf(p.findingCount)} finding(s), file-integrity ${fimState}` };
    }
    case "host-malware":
      return { status, summary: status === "found" ? `${numOf(p.infectedCount)} infected of ${numOf(p.filesScanned)} scanned` : "no malware detected" };
    case "crowdsec":
      return { status, summary: `${numOf(p.localDetections)} local detection(s) (community blocklist is operational signal, not risk)` };
    default:
      return { status, summary: status };
  }
}

// The client host-posture summary, fed by the agent's signed evidence: one row per reader
// capability the agent reports, with the honest-states flip in place. Roadmap where no agent is
// enrolled or authorized for it, live on fresh signed evidence whose reading is real, and
// unavailable when the agent has gone silent past the window or the reading itself is
// unavailable or stale (a present-only tool absent), never a fabricated clean. Client-boundary
// safe: it reads only this client's own agent evidence. PII-free: counts and roles only.
export async function hostAgentPostureForClient(orgId: string, clientId: string, now: Date = new Date()): Promise<HostAgentPostureRow[]> {
  const readerCaps = Object.keys(HOST_AGENT_READERS);
  const flip = await hostAgentCapabilityStatesForClient(orgId, clientId, now);
  const evidence = await prisma.hostAgentEvidence.findMany({
    where: { orgId, clientId, capability: { in: readerCaps } },
    orderBy: { issuedAt: "desc" },
    select: { capability: true, host: true, issuedAt: true, payload: true },
  });
  const latest = new Map<string, { host: string; issuedAt: Date; payload: unknown }>();
  for (const e of evidence) if (!latest.has(e.capability)) latest.set(e.capability, { host: e.host, issuedAt: e.issuedAt, payload: e.payload });
  const freshFloor = now.getTime() - HOST_AGENT_FRESHNESS_MS;

  return readerCaps.map((cap): HostAgentPostureRow => {
    const kind = HOST_AGENT_READERS[cap];
    const name = READER_NAMES[cap] ?? cap;
    const f = flip.get(cap);
    const ev = latest.get(cap);
    // No active, authorized agent covers this capability: the honest roadmap state.
    if (!f) {
      return { capability: cap, name, kind, state: "roadmap", reading: "roadmap", summary: "no agent enrolled and authorized for this capability yet", host: ev?.host ?? null, lastEvidenceAt: null, fresh: false };
    }
    const host = f.host;
    const lastEvidenceAt = f.lastEvidenceAt;
    const fresh = lastEvidenceAt != null && lastEvidenceAt.getTime() >= freshFloor;
    // The agent is silent or its authorization lapsed: unavailable, never a clean bill.
    if (f.state === "unavailable") {
      return { capability: cap, name, kind, state: "unavailable", reading: "silent", summary: f.note, host, lastEvidenceAt, fresh };
    }
    // Fresh signed evidence exists. Read the actual reading: an unavailable or stale reading
    // (for example a present-only tool absent) is surfaced honestly as unavailable, never live.
    const { status, summary } = readerSummary(cap, payloadObj(ev?.payload));
    const state: HostAgentPostureState = status === "unavailable" || status === "stale" ? "unavailable" : "live";
    return { capability: cap, name, kind, state, reading: status, summary, host, lastEvidenceAt, fresh };
  });
}

export type HostAgentRow = {
  id: string;
  host: string;
  clientId: string | null;
  clientName: string | null;
  status: string;
  capabilities: string[];
  enrolledAt: Date | null;
  lastSeenAt: Date | null;
  revokedAt: Date | null;
  fresh: boolean; // an active agent seen within the freshness window
};

// Enrolled agents for the active scope (estate sees all; a client sees only its own),
// for the agent-status dashboard view.
export async function hostAgentsForScope(orgId: string, scope: ActiveScope, now: Date = new Date()): Promise<HostAgentRow[]> {
  const agents = await prisma.hostAgent.findMany({
    where: { orgId, ...(scope.kind === "client" ? { clientId: scope.clientId } : {}) },
    orderBy: [{ status: "asc" }, { createdAt: "desc" }],
  });
  const clientIds = [...new Set(agents.map((a) => a.clientId).filter((c): c is string => Boolean(c)))];
  const clients = clientIds.length ? await prisma.client.findMany({ where: { orgId, id: { in: clientIds } }, select: { id: true, name: true } }) : [];
  const nameById = new Map(clients.map((c) => [c.id, c.name]));
  const freshFloor = now.getTime() - HOST_AGENT_FRESHNESS_MS;
  return agents.map((a) => ({
    id: a.id,
    host: a.host,
    clientId: a.clientId,
    clientName: a.clientId ? nameById.get(a.clientId) ?? null : null,
    status: a.status,
    capabilities: a.capabilities,
    enrolledAt: a.enrolledAt,
    lastSeenAt: a.lastSeenAt,
    revokedAt: a.revokedAt,
    fresh: a.status === "active" && a.lastSeenAt != null && a.lastSeenAt.getTime() >= freshFloor,
  }));
}

// ---- per-agent drill-down (operational and trust focused) ------------------

export type HostAgentCapabilityStatus = { capability: string; state: "live" | "unavailable" | "roadmap" | "pending"; fresh: boolean; lastEvidenceAt: Date | null };
export type HostAgentDrilldownRow = HostAgentRow & { caps: HostAgentCapabilityStatus[] };

// Per-agent drill-down for the active scope: for each enrolled agent, its last report time and
// freshness, and per authorized capability whether it is live (fresh signed evidence),
// unavailable (reported but gone silent past the window), pending (enrolled, no report yet) or
// roadmap (the agent is revoked, so its capabilities flip back). Scope-bound and boundary-safe:
// a client scope sees only its own agents. This is the operational and trust view; the findings
// these reports surface live in the unified client cybersecurity view, not a findings island.
export async function hostAgentDrilldownForScope(orgId: string, scope: ActiveScope, now: Date = new Date()): Promise<HostAgentDrilldownRow[]> {
  const rows = await hostAgentsForScope(orgId, scope, now);
  if (rows.length === 0) return [];
  const agentIds = rows.map((r) => r.id);
  const evidence = await prisma.hostAgentEvidence.findMany({
    where: { orgId, agentId: { in: agentIds } },
    orderBy: { issuedAt: "desc" },
    select: { agentId: true, capability: true, issuedAt: true },
  });
  // latest evidence per (agent, capability).
  const latest = new Map<string, Date>();
  for (const e of evidence) {
    const key = `${e.agentId}:${e.capability}`;
    if (!latest.has(key)) latest.set(key, e.issuedAt);
  }
  const freshFloor = now.getTime() - HOST_AGENT_FRESHNESS_MS;
  return rows.map((r) => ({
    ...r,
    caps: r.capabilities.map((cap): HostAgentCapabilityStatus => {
      if (r.status === "revoked") return { capability: cap, state: "roadmap", fresh: false, lastEvidenceAt: null };
      const at = latest.get(`${r.id}:${cap}`) ?? null;
      const fresh = at != null && at.getTime() >= freshFloor;
      const state: HostAgentCapabilityStatus["state"] = at == null ? "pending" : fresh ? "live" : "unavailable";
      return { capability: cap, state, fresh, lastEvidenceAt: at };
    }),
  }));
}

export type HostAuthorizationRow = {
  id: string;
  clientId: string;
  clientName: string | null;
  engagementRef: string;
  hosts: string[];
  capabilities: string[];
  authorizedBy: string;
  acknowledgedBy: string;
  startsAt: Date;
  expiresAt: Date;
  // The effective status across the two-party flow and the clock: awaiting_client (drafted, the
  // client has not signed), awaiting_estate (client-signed, awaiting countersignature), authorized
  // (active and currently valid), pending (active but before its start), expired (active but past
  // its expiry), rejected (declined in review), or revoked. Honest: only "authorized" permits
  // enrollment.
  status: "awaiting_client" | "awaiting_estate" | "authorized" | "pending" | "expired" | "rejected" | "revoked";
  // The two-party signature provenance (name and title only as signatory PII).
  clientSignedBy: string | null;
  clientSignedTitle: string | null;
  clientSignedAt: Date | null;
  countersignedBy: string | null;
  countersignedAt: Date | null;
  rejectedReason: string | null;
  // The versioned consent the client acknowledged (version and hash only, no PII).
  consentVersion: string | null;
  consentHash: string | null;
  // Whether the executed agreement PDF has been generated (on countersign) and is downloadable.
  executedAgreementAt: Date | null;
  hasExecutedAgreement: boolean;
  // Whether a live (unexpired, unconsumed) client signing link exists right now.
  signLinkActive: boolean;
  signLinkExpiresAt: Date | null;
};

// Scope authorizations for the active scope (estate sees all client authorizations; a client
// sees only its own), for the dashboard. The estate's own hosts are the owned-asset path and
// carry no authorization record, so none appear here for the estate's own infrastructure.
export async function hostAuthorizationsForScope(orgId: string, scope: ActiveScope, now: Date = new Date()): Promise<HostAuthorizationRow[]> {
  const auths = await prisma.hostAgentAuthorization.findMany({
    where: { orgId, ...(scope.kind === "client" ? { clientId: scope.clientId } : {}) },
    orderBy: [{ status: "asc" }, { createdAt: "desc" }],
    // Select the scalar fields the surface needs; never the executedPdf bytes (fetched on download).
    select: { id: true, clientId: true, engagementRef: true, hosts: true, capabilities: true, authorizedBy: true, acknowledgedBy: true, startsAt: true, expiresAt: true, status: true, clientSignedBy: true, clientSignedTitle: true, clientSignedAt: true, countersignedBy: true, countersignedAt: true, rejectedReason: true, consentVersion: true, consentHash: true, executedAgreementAt: true, signLinkTokenHash: true, signLinkExpiresAt: true },
  });
  const clientIds = [...new Set(auths.map((a) => a.clientId))];
  const clients = clientIds.length ? await prisma.client.findMany({ where: { orgId, id: { in: clientIds } }, select: { id: true, name: true } }) : [];
  const nameById = new Map(clients.map((c) => [c.id, c.name]));
  return auths.map((a) => {
    let status: HostAuthorizationRow["status"];
    if (a.status === "revoked") status = "revoked";
    else if (a.status === "rejected") status = "rejected";
    else if (a.status === "draft") status = "awaiting_client";
    else if (a.status === "client_signed") status = "awaiting_estate";
    else if (a.startsAt.getTime() > now.getTime()) status = "pending";
    else if (a.expiresAt.getTime() <= now.getTime()) status = "expired";
    else status = "authorized";
    return {
      id: a.id,
      clientId: a.clientId,
      clientName: nameById.get(a.clientId) ?? null,
      engagementRef: a.engagementRef,
      hosts: a.hosts,
      capabilities: a.capabilities,
      authorizedBy: a.authorizedBy,
      acknowledgedBy: a.acknowledgedBy,
      startsAt: a.startsAt,
      expiresAt: a.expiresAt,
      status,
      clientSignedBy: a.clientSignedBy,
      clientSignedTitle: a.clientSignedTitle,
      clientSignedAt: a.clientSignedAt,
      countersignedBy: a.countersignedBy,
      countersignedAt: a.countersignedAt,
      rejectedReason: a.rejectedReason,
      consentVersion: a.consentVersion,
      consentHash: a.consentHash,
      executedAgreementAt: a.executedAgreementAt,
      hasExecutedAgreement: a.executedAgreementAt != null,
      signLinkActive: a.status === "draft" && a.signLinkTokenHash != null && (a.signLinkExpiresAt == null || a.signLinkExpiresAt.getTime() > now.getTime()),
      signLinkExpiresAt: a.signLinkExpiresAt,
    };
  });
}

// The host-agent audit trail (enrollment, ingest, revoke, authorization grant/revoke), scoped
// to the org, for the dashboard. Surfaces the auditable record of every control-plane action.
export async function hostAgentAuditForOrg(orgId: string, limit = 40) {
  return prisma.auditEvent.findMany({
    where: { orgId, action: { startsWith: "host-agent." } },
    orderBy: { createdAt: "desc" },
    take: limit,
    select: { id: true, action: true, actorType: true, actorId: true, entityId: true, after: true, createdAt: true },
  });
}
