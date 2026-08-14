import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { buildReportModel, slug, type Scope } from "@/lib/report/model";
import { renderReportHtml } from "@/lib/report/html";
import { htmlToPdf } from "@/lib/report/pdf";

/*
 * The assessment report as a downloadable PDF, profile aware. It builds the same
 * real-data model and HTML the preview route uses, then prints it with headless
 * Chromium. Returns application/pdf as an attachment named KOR-{date}-{name}.pdf.
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  const tenant = await requireTenant();
  const active = await getActiveScope(tenant.orgId);
  const scope: Scope = active.kind === "client" ? { kind: "client", clientId: active.clientId, clientName: active.clientName } : { kind: "estate" };
  const model = await buildReportModel(tenant.orgId, tenant.orgName, scope);
  const html = renderReportHtml(model);

  try {
    const pdf = await htmlToPdf(html);
    const filename = `KOR-${model.assessmentDate}-${slug(model.name)}.pdf`;
    // The Web Response type in this TS lib does not list TypedArray in BodyInit,
    // though the runtime accepts it; cast to satisfy the checker.
    return new Response(pdf as unknown as BodyInit, {
      headers: {
        "content-type": "application/pdf",
        "content-disposition": `attachment; filename="${filename}"`,
        "cache-control": "no-store",
      },
    });
  } catch (e) {
    const message = e instanceof Error ? e.message : "could not render PDF";
    return new Response(`PDF generation failed: ${message}`, { status: 500, headers: { "content-type": "text/plain" } });
  }
}
