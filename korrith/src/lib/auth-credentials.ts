import bcrypt from "bcryptjs";
import { z } from "zod";

import { prisma } from "@/lib/prisma";

/*
 * Client-login S3c -- the credentials seams, factored OUT of auth.ts so they carry no NextAuth import and are
 * unit-testable directly. authorize() (auth.ts) composes verifyPassword + secondFactorSatisfied; this factoring
 * is behavior-preserving (the operator login is byte-identical to pre-S3c) and gives MFA a real seam.
 */

export const credentialsSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
});

// The session user the credentials provider returns. Shaped exactly as the pre-S3c authorize() result.
export type AuthUser = {
  id: string;
  email: string;
  name: string | null;
  orgId: string;
  orgName: string;
  role: string;
  clientId: string | null;
  tokenVersion: number;
};

// The password-verification seam. Steps 1-4 of the old authorize(), VERBATIM: zod-parse, user+org lookup,
// bcrypt.compare, and the S0 principal-type invariant. Returns the session user, or null on any failure (no
// user, no hash, bad password, or a malformed principal row). Both operator and client principals flow through
// the SAME check -- a client is admitted only when role='client' AND clientId is set; an operator only when
// clientId is null.
export async function verifyPassword(raw: unknown): Promise<AuthUser | null> {
  const parsed = credentialsSchema.safeParse(raw);
  if (!parsed.success) return null;

  const { email, password } = parsed.data;
  const user = await prisma.user.findUnique({
    where: { email },
    include: { org: true },
  });
  if (!user || !user.passwordHash) return null;

  const valid = await bcrypt.compare(password, user.passwordHash);
  if (!valid) return null;

  // Principal-type invariant (defense in depth alongside the user_client_principal_ck DB CHECK):
  // a client user MUST carry a clientId; an operator (owner|admin|member) MUST NOT. (Client-login S0.)
  const isClient = user.role === "client";
  if (isClient && !user.clientId) return null;
  if (!isClient && user.clientId) return null;

  return {
    id: user.id,
    email: user.email,
    name: user.name,
    orgId: user.orgId,
    orgName: user.org.name,
    role: user.role,
    // Carried into the session so Stage 1 DERIVES scope from the session instead of the cookie. Null for an
    // operator; the real client id for a client principal.
    clientId: user.clientId ?? null,
    // S3b: carried so requireTenant/getTenant can reject a live JWT whose version was rotated (forced re-login).
    tokenVersion: user.tokenVersion,
  };
}

// The SECOND-FACTOR seam. Always true for now (no MFA yet) so the login is byte-identical to pre-S3c. The TOTP
// stage inserts a real check HERE -- authorize() already gates on it, so a future `false` blocks login without
// rewriting the flow. `code` is unused today; it is the shape the TOTP stage will read.
export function secondFactorSatisfied(_user: AuthUser, _code?: string): boolean {
  return true;
}

// The AUTH-METHOD seam. A login credential has a METHOD. Today the only method is "password" (bcrypt). A future
// enterprise/government stage adds "federated" (validate an OIDC/SAML assertion from an IdP) and/or "client-cert"
// (validate a certificate) as NEW branches, WITHOUT rewriting the flow. HARD LINE for those future branches: a
// federated login returns only "subject X at org Y" (the IdP handled the card/eID + PIN); Korrith receives and
// stores an OPAQUE IdP subject reference (User.externalId), NEVER a raw government ID / national ID / SSN.
export type AuthMethod = "password"; // future: | "federated" | "client-cert"

// Classify the credential method from the provider input. Today everything is password; a future federated /
// client-cert callback would carry its own marker and this would return that method. Kept trivial + total so
// the dispatch below is exhaustive and the password path is byte-identical.
export function credentialMethod(_raw: unknown): AuthMethod {
  return "password";
}

// Dispatch the credential to its method's verifier. S3c implements ONLY the password branch (-> verifyPassword,
// so an operator/client password login is byte-identical to calling verifyPassword directly). A future method
// inserts as another case; an unrecognized method fails closed (null). authorize() composes this with the
// second-factor seam.
export async function authenticateCredential(raw: unknown): Promise<AuthUser | null> {
  switch (credentialMethod(raw)) {
    case "password":
      return verifyPassword(raw);
    // future: case "federated": return verifyFederatedAssertion(raw); // opaque IdP subject only, never an ID number
    // future: case "client-cert": return verifyClientCertificate(raw);
    default:
      return null; // fail closed on an unrecognized method
  }
}
