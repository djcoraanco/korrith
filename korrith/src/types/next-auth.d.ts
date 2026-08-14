import type { DefaultSession } from "next-auth";

// Augment the Auth.js types with org membership so org scoping is type safe
// across the app.
declare module "next-auth" {
  interface Session {
    user: {
      id: string;
      orgId: string;
      orgName: string;
      role: string;
      // Client-login Stage 0: the client binding. Null for operators (owner|admin|member). Stage 1 will
      // derive scope from this instead of the request cookie.
      clientId: string | null;
      // S3b: the session's token version for revocation. Always a number -- the session callback coalesces a
      // pre-S3b token (no claim) to 0 (the User default), so old sessions survive the deploy. requireTenant/
      // getTenant reject when it no longer matches the user's current version.
      tokenVersion: number;
    } & DefaultSession["user"];
  }

  interface User {
    orgId: string;
    orgName: string;
    role: string;
    clientId: string | null;
    tokenVersion: number;
  }
}

declare module "next-auth/jwt" {
  interface JWT {
    id: string;
    orgId: string;
    orgName: string;
    role: string;
    clientId: string | null;
    tokenVersion?: number;
  }
}
