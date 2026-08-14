import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { buildReportModel, type Scope } from "@/lib/report/model";
import { renderReportHtml } from "@/lib/report/html";

/*
 * The assessment report as a standalone HTML document, profile aware: a client
 * profile renders that client's external-assessment report, the estate renders
 * the roll-up across every client. This is the same document the PDF export
 * prints, served as HTML so it can be previewed and asserted in the smoke test.
 * Route handlers are not wrapped by the dashboard layout, so the report stands
 * on its own without the app chrome.
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  const tenant = await requireTenant();
  const active = await getActiveScope(tenant.orgId);
  const scope: Scope = active.kind === "client" ? { kind: "client", clientId: active.clientId, clientName: active.clientName } : { kind: "estate" };
  const model = await buildReportModel(tenant.orgId, tenant.orgName, scope);
  const html = renderReportHtml(model);
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
}
