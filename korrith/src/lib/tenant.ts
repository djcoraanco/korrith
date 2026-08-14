import { redirect } from "next/navigation";

import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

// Client-login S3b -- REVOCATION on a stateless JWT. A JWT can't be revoked by deleting the row: the claims
// are baked into the token until it expires. This per-request check IS the entire mechanism -- it runs in the
// two universal session resolvers (requireTenant / getTenant), the ONLY two `auth()` call sites in the app,
// so it covers every authenticated request. Revoking = set User.disabledAt (disable) and/or bump
// User.tokenVersion (rotate); the very next request is then rejected.
//
// sessionRevoked is the PURE verdict (testable without a DB): REJECT when the user row is missing (deleted),
// disabled, or its tokenVersion no longer matches the session's. OLD-SESSION SAFETY: a session minted before
// this deploy carries no tokenVersion claim; treat a missing claim as version 0 (the User default from S0) so
// existing operator sessions are NOT all force-logged-out on deploy -- only a real disable or an explicit
// version bump rejects them.
export function sessionRevoked(
  sessionTokenVersion: number | null | undefined,
  row: { disabledAt: Date | null; tokenVersion: number } | null,
): boolean {
  if (!row) return true; // the user row is gone (deleted)
  if (row.disabledAt != null) return true; // disabled
  return (sessionTokenVersion ?? 0) !== row.tokenVersion; // rotated / forced re-login
}

// The DB-backed check: one indexed lookup on the primary key (User.id). requireTenant/getTenant call this
// after resolving the session; true means reject.
async function revocationRejects(userId: string, sessionTokenVersion: number | null | undefined): Promise<boolean> {
  const row = await prisma.user.findUnique({ where: { id: userId }, select: { disabledAt: true, tokenVersion: true } });
  return sessionRevoked(sessionTokenVersion, row);
}

export type Tenant = {
  userId: string;
  orgId: string;
  orgName: string;
  role: string;
  email: string;
  name: string | null;
  // Client-login: the principal type. NULL => OPERATOR (owner|admin|member; cookie-driven scope, may reach
  // the estate). NOT NULL => CLIENT (role='client'; scope HARDWIRED to this clientId, cookie ignored, estate
  // unreachable). The role<=>clientId invariant is enforced by the DB CHECK (0055) and authorize().
  clientId: string | null;
};

/**
 * Resolve the current tenant context from the Auth.js session. Use this at the
 * top of every server component and server action so that all data access is
 * filtered to the caller's org. Redirects to the login page when there is no
 * session.
 */
export async function requireTenant(): Promise<Tenant> {
  const session = await auth();
  if (!session?.user?.orgId) {
    redirect("/login");
  }
  // S3b: reject a revoked/disabled/rotated user's live JWT on THIS request (redirect to sign-in, matching the
  // no-session behavior above). This is the choke point -- a revoked user cannot resolve a tenant anywhere.
  if (await revocationRejects(session.user.id, session.user.tokenVersion)) {
    redirect("/login");
  }
  return {
    userId: session.user.id,
    orgId: session.user.orgId,
    orgName: session.user.orgName,
    role: session.user.role,
    email: session.user.email ?? "",
    name: session.user.name ?? null,
    clientId: session.user.clientId ?? null,
  };
}

/**
 * Non redirecting variant for API routes. Returns null when unauthenticated so
 * the caller can decide on the response shape.
 */
export async function getTenant(): Promise<Tenant | null> {
  const session = await auth();
  if (!session?.user?.orgId) return null;
  // S3b: a revoked/disabled/rotated user's live JWT resolves to null here (routes then return their 401),
  // matching the no-session behavior above.
  if (await revocationRejects(session.user.id, session.user.tokenVersion)) return null;
  return {
    userId: session.user.id,
    orgId: session.user.orgId,
    orgName: session.user.orgName,
    role: session.user.role,
    email: session.user.email ?? "",
    name: session.user.name ?? null,
    clientId: session.user.clientId ?? null,
  };
}

// Client-login S1: a client principal (clientId set) is an UNTRUSTED, scope-pinned user. It may perform NO
// operator action -- scope switching, client management, sweeps, Layer-3 / active-testing, agent enrollment,
// anything outbound or costly. requireOperator DENIES a client principal outright (default-deny) and returns
// the operator tenant otherwise. Use it in place of requireTenant at the top of every operator-only action.
// (READ pages/routes keep requireTenant + principal-typed getActiveScope, which pins a client to its own scope.)
export async function requireOperator(): Promise<Tenant> {
  const t = await requireTenant();
  if (t.clientId != null) redirect("/dashboard");
  return t;
}

// True when the caller is a client principal (used by routes to return a 403 rather than redirect).
export function isClientPrincipal(t: Tenant): boolean {
  return t.clientId != null;
}
