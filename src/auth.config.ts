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
      }
      return token;
    },
    session({ session, token }) {
      if (session.user) {
        session.user.id = token.id as string;
        session.user.orgId = token.orgId as string;
        session.user.orgName = token.orgName as string;
        session.user.role = token.role as string;
      }
      return session;
    },
  },
} satisfies NextAuthConfig;
