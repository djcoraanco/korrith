import { createHash, randomBytes } from "node:crypto";

import bcrypt from "bcryptjs";

import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";

/*
 * Client-login Stage 3a -- PROVISIONING ONLY. An operator invites a user AGAINST AN EXISTING Client; consuming
 * the invite (set-password) mints a role='client' User bound to that same clientId. This module does NOT log
 * anyone in: there is no signIn, no session, no set-password page -- a provisioned client user simply exists
 * in the DB. The login flow is Stage 3c (gated on S1+S2 being live).
 *
 * THE NO-DUPLICATE-IDENTITY GUARANTEE is structural: the invite carries an EXISTING clientId (validated
 * against the operator's org, so it can never create a Client, never target a sibling org, never invent a
 * clientId), and consume creates the principal via prisma.user.create ONLY. The ONLY two prisma .create calls
 * in this module are clientUserInvite.create and user.create -- there is NO client.create / org.create /
 * asset.create anywhere here (a test grep-lock proves it by allowlist). A second user for the same client is a
 * second invite to the same clientId -> a second User sharing that clientId, with no Client ever created. The
 * DB backs it: User.clientId FK + the role='client' <=> clientId NOT NULL CHECK (migration 0055).
 */

// A set-password invite is single-use and expires after this window (long enough for the invitee to act,
// short enough that a stale link is dead). Mirrors the host-agent SIGN_LINK TTL, not the 15-min enrollment TTL.
export const CLIENT_INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

// The stored reference is a hash, never the token itself (mirrors hashEnrollmentToken).
function hashClientInviteToken(token: string): string {
  return createHash("sha256").update(`client-user-invite:${token}`).digest("hex");
}

export type IssueInviteInput = { clientId: string; email: string; createdBy?: string | null };
export type IssueInviteResult =
  | { ok: true; token: string; inviteId: string; expiresAt: Date }
  | { ok: false; reason: string };

// Issue an invite bound to an EXISTING Client in the operator's org. Returns the plaintext token ONCE (only
// its hash is stored). NEVER creates a Client -- the clientId must already exist in orgId. Caller must be an
// operator (the issue action is requireOperator-gated); this library takes the operator's orgId directly.
export async function issueClientUserInvite(orgId: string, input: IssueInviteInput, opts: { now?: Date } = {}): Promise<IssueInviteResult> {
  const now = opts.now ?? new Date();
  const email = input.email.trim().toLowerCase();
  if (!email || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return { ok: false, reason: "a valid email is required" };

  // The clientId MUST be an existing Client in THIS operator's org (never create one, never a sibling org's).
  const client = await prisma.client.findFirst({ where: { id: input.clientId, orgId }, select: { id: true } });
  if (!client) return { ok: false, reason: "that client was not found in your organization" };

  const token = `kinv_${randomBytes(24).toString("hex")}`;
  const expiresAt = new Date(now.getTime() + CLIENT_INVITE_TTL_MS);
  const rec = await prisma.clientUserInvite.create({
    data: { orgId, clientId: client.id, email, tokenHash: hashClientInviteToken(token), role: "client", expiresAt, createdBy: input.createdBy ?? null },
  });
  await recordAudit({ orgId, actorType: "user", actorId: input.createdBy ?? null, action: "client-user.invite.created", entityType: "client-user-invite", entityId: rec.id, after: { clientId: client.id, email, expiresAt: expiresAt.toISOString() } });
  return { ok: true, token, inviteId: rec.id, expiresAt };
}

export type ConsumeInviteResult =
  // S3c: `email` is carried on the ok result (additive only) so the set-password action can signIn the new
  // client user with the same credentials it just created. No consume behavior changes.
  | { ok: true; userId: string; clientId: string; email: string }
  | { ok: false; reason: string };

// Consume an invite: verify (recognized, unexpired, unused), atomically CLAIM it (single-use -- exactly one
// concurrent consume wins), then create the client User via prisma.user.create ONLY: role='client', clientId
// = the invite's EXISTING clientId, orgId = the operator org. NO Client/Org is created. Does NOT log the user
// in (no signIn, no session -- Stage 3c).
export async function consumeClientUserInvite(token: string, password: string, opts: { now?: Date } = {}): Promise<ConsumeInviteResult> {
  const now = opts.now ?? new Date();
  if (!token) return { ok: false, reason: "an invite token is required" };
  if (!password || password.length < 8) return { ok: false, reason: "a password of at least 8 characters is required" };

  const invite = await prisma.clientUserInvite.findUnique({ where: { tokenHash: hashClientInviteToken(token) } });
  if (!invite) return { ok: false, reason: "invite not recognized" };
  if (invite.usedAt) return { ok: false, reason: "invite already used" };
  if (invite.expiresAt.getTime() <= now.getTime()) return { ok: false, reason: "invite expired" };

  // Single-use: claim atomically. The WHERE usedAt:null makes this race-safe -- of two concurrent consumes,
  // exactly one gets count===1 and proceeds; the other sees the row already claimed and stops here.
  const claimed = await prisma.clientUserInvite.updateMany({ where: { id: invite.id, usedAt: null }, data: { usedAt: now } });
  if (claimed.count !== 1) return { ok: false, reason: "invite already used" };

  const passwordHash = await bcrypt.hash(password, 12);
  let userId: string;
  try {
    const user = await prisma.user.create({
      data: { email: invite.email, role: "client", clientId: invite.clientId, orgId: invite.orgId, passwordHash },
      select: { id: true },
    });
    userId = user.id;
  } catch {
    // A unique-email collision (a User already exists for this email). Release the claim so the invite can be
    // retried once the conflict is resolved. Still NEVER creates a Client.
    await prisma.clientUserInvite.updateMany({ where: { id: invite.id }, data: { usedAt: null } });
    return { ok: false, reason: "a user with this email already exists" };
  }
  await prisma.clientUserInvite.update({ where: { id: invite.id }, data: { usedByUserId: userId } });
  await recordAudit({ orgId: invite.orgId, actorType: "automation", actorId: userId, action: "client-user.provisioned", entityType: "user", entityId: userId, after: { clientId: invite.clientId, email: invite.email } });
  return { ok: true, userId, clientId: invite.clientId, email: invite.email };
}
