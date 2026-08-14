import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { buildReportModel, slug, type Scope } from "@/lib/report/model";
import { renderReportPptx } from "@/lib/report/pptx";

/*
 * The assessment report as a downloadable PowerPoint deck, profile aware. It
 * builds the SAME real-data model the PDF and the preview use, then renders a
 * presentation cut with PptxGenJS (pure JS, no browser, no native deps). A client
 * scope produces the client deck (no operational findings); the estate scope adds
 * the operational section. Returns the .pptx as an attachment.
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  const tenant = await requireTenant();
  const active = await getActiveScope(tenant.orgId);
  const scope: Scope = active.kind === "client" ? { kind: "client", clientId: active.clientId, clientName: active.clientName } : { kind: "estate" };
  const model = await buildReportModel(tenant.orgId, tenant.orgName, scope);

  try {
    const deck = await renderReportPptx(model);
    const filename = `KOR-${model.assessmentDate}-${slug(model.name)}.pptx`;
    return new Response(deck as unknown as BodyInit, {
      headers: {
        "content-type": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "content-disposition": `attachment; filename="${filename}"`,
        "cache-control": "no-store",
      },
    });
  } catch (e) {
    const message = e instanceof Error ? e.message : "could not render deck";
    return new Response(`PPTX generation failed: ${message}`, { status: 500, headers: { "content-type": "text/plain" } });
  }
}
