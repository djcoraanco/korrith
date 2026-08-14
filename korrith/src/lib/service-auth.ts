import { getTenant, isClientPrincipal } from "@/lib/tenant";

/**
 * Authenticates a request to the small machine facing API used by n8n and
 * agents. A caller is authorized if either:
 *   1. it carries a valid Auth.js session (a logged in operator), or
 *   2. it presents the shared service bearer token.
 *
 * Returns the resolved orgId, or null when the caller is not authorized.
 * Service callers must name the target org in the request body since they have
 * no session of their own.
 */
export async function authorizeServiceRequest(
  request: Request,
  bodyOrgId?: string
): Promise<{ orgId: string; authorType: "user" | "automation"; authorId: string | null } | null> {
  // 1. Session based caller (operator using the dashboard). A failed session read (e.g. the session store
  // is briefly unreachable, or there is no request context) is treated as "no session" and falls through to
  // token auth, never crashing the handler.
  let tenant: Awaited<ReturnType<typeof getTenant>> = null;
  try {
    tenant = await getTenant();
  } catch {
    tenant = null;
  }
  if (tenant) {
    // Client-login S3d: a service request is an OPERATOR/SYSTEM operation (a sweep, a CI gate, a
    // remediation, a version-log write). A CLIENT principal is never a valid service caller -- deny it here,
    // in one place, so every route using authorizeServiceRequest (present and future) is client-safe. The
    // operator session path and the service-token path below are unaffected.
    if (isClientPrincipal(tenant)) return null;
    return { orgId: tenant.orgId, authorType: "user", authorId: tenant.userId };
  }

  // 2. Service token caller (n8n or an agent).
  const token = process.env.SERVICE_API_TOKEN;
  if (!token) return null;

  const header = request.headers.get("authorization") ?? "";
  const presented = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!presented || presented !== token) return null;
  if (!bodyOrgId) return null;

  return { orgId: bodyOrgId, authorType: "automation", authorId: null };
}
