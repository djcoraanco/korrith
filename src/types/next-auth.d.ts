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
    } & DefaultSession["user"];
  }

  interface User {
    orgId: string;
    orgName: string;
    role: string;
  }
}

declare module "next-auth/jwt" {
  interface JWT {
    id: string;
    orgId: string;
    orgName: string;
    role: string;
  }
}
