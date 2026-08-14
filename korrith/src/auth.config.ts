import type { NextAuthConfig } from "next-auth";

/**
 * Edge safe Auth.js configuration. This half holds no database or crypto
 * imports so it can run inside the middleware. The Credentials provider and its
 * database lookup live in auth.ts, which runs only in the Node runtime.
 *
 * Auth is handled entirely by Auth.js (NextAuth). We never hand roll sessions.
 */
export const authConfig = {
  pages: {
    signIn: "/login",
  },
  trustHost: true,
  session: { strategy: "jwt" },
  providers: [],
  callbacks: {
    authorized({ auth, request: { nextUrl } }) {
      const isLoggedIn = Boolean(auth?.user);
      const path = nextUrl.pathname;

      // API routes authenticate themselves (session or service token).
      if (path.startsWith("/api")) return true;

      // The client scope-authorization signing surface is public by design: it authenticates by a
      // secure, single-use, expiring signing token in the URL, not a login, so Korrith stays
      // operator-facing with no client-account surface. A client only ever reaches their own
      // authorization via their link; the route itself is boundary-safe. The active-testing Rules of
      // Engagement signing surface is the same pattern, public by its single-use token.
      if (path.startsWith("/authorize") || path.startsWith("/active-authorize")) return true;

      // The Phase-5 public verifier is public BY DESIGN: a relying party (an underwriter or a third-party-
      // risk team) with no Korrith account verifies a shared bundle on its own cryptographic merits. The route
      // is pure crypto over pasted content: it writes nothing, reads no tenant data, and reveals only what the
      // holder shared. "Verify, don't trust" needs no login.
      if (path.startsWith("/verify")) return true;

      // Client-login S3c: the set-password page is public BY DESIGN so an UN-authenticated invitee can reach
      // it. The single-use, expiring kinv_ invite token in the URL is the gate (not a login): an invalid /
      // expired / used token creates no user and mints no session. Same public-by-token pattern as /authorize.
      if (path.startsWith("/set-password")) return true;

      const isOnLogin = path.startsWith("/login");
      if (isOnLogin) {
        if (isLoggedIn) {
          return Response.redirect(new URL("/dashboard", nextUrl));
        }
        return true;
      }

      // Everything else requires an authenticated, org scoped session.
      return isLoggedIn;
    },
    jwt({ token, user }) {
      if (user) {
        token.id = user.id as string;
        token.orgId = user.orgId;
        token.orgName = user.orgName;
        token.role = user.role;
        // Client-login Stage 0: carry the client binding in the token. Null for operators. Stage 1 will
        // derive scope from this instead of the request cookie; nothing reads it for scope yet.
        token.clientId = user.clientId ?? null;
        // S3b: carry the token version so revocation (requireTenant/getTenant) can reject a rotated session.
        token.tokenVersion = user.tokenVersion;
      }
      return token;
    },
    session({ session, token }) {
      if (session.user) {
        session.user.id = token.id as string;
        session.user.orgId = token.orgId as string;
        session.user.orgName = token.orgName as string;
        session.user.role = token.role as string;
        session.user.clientId = (token.clientId as string | null) ?? null;
        // S3b: coalesce a pre-S3b token (no tokenVersion claim) to 0 (the User default), so old operator
        // sessions survive the deploy (0 vs a user still at 0 -> not revoked). Only a real disable or an
        // explicit version bump rejects them.
        session.user.tokenVersion = (token.tokenVersion as number | undefined) ?? 0;
      }
      return session;
    },
  },
} satisfies NextAuthConfig;
