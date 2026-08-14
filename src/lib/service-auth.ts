import { getTenant } from "@/lib/tenant";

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
  // 1. Session based caller (operator using the dashboard).
  const tenant = await getTenant();
  if (tenant) {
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
