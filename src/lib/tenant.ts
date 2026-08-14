import { redirect } from "next/navigation";

import { auth } from "@/auth";

export type Tenant = {
  userId: string;
  orgId: string;
  orgName: string;
  role: string;
  email: string;
  name: string | null;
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
  return {
    userId: session.user.id,
    orgId: session.user.orgId,
    orgName: session.user.orgName,
    role: session.user.role,
    email: session.user.email ?? "",
    name: session.user.name ?? null,
  };
}

/**
 * Non redirecting variant for API routes. Returns null when unauthenticated so
 * the caller can decide on the response shape.
 */
export async function getTenant(): Promise<Tenant | null> {
  const session = await auth();
  if (!session?.user?.orgId) return null;
  return {
    userId: session.user.id,
    orgId: session.user.orgId,
    orgName: session.user.orgName,
    role: session.user.role,
    email: session.user.email ?? "",
    name: session.user.name ?? null,
  };
}
