import { requireOperator } from "@/lib/tenant";
import { getExecutedActiveTestAgreementPdf } from "@/lib/agents/active-testing";

/*
 * Download the executed Active Testing Rules of Engagement Agreement PDF. Operator only and
 * tenant-scoped: it streams the PDF stored against the authorization on countersign. 404 until it
 * exists (the authorization is active), so nothing is ever fabricated.
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function slug(s: string): string {
  return s.replace(/[^a-z0-9]+/gi, "-").replace(/^-+|-+$/g, "").toLowerCase() || "roe";
}

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const tenant = await requireOperator();
  if (tenant.role !== "owner" && tenant.role !== "admin") {
    return new Response("Only an operator can download the executed agreement.", { status: 403, headers: { "content-type": "text/plain" } });
  }
  const { id } = await params;
  const doc = await getExecutedActiveTestAgreementPdf(tenant.orgId, id);
  if (!doc) {
    return new Response("No executed Rules of Engagement agreement on file for this authorization yet.", { status: 404, headers: { "content-type": "text/plain" } });
  }
  const filename = `KOR-roe-${slug(doc.engagementRef)}.pdf`;
  return new Response(doc.pdf as unknown as BodyInit, {
    headers: {
      "content-type": "application/pdf",
      "content-disposition": `attachment; filename="${filename}"`,
      "cache-control": "no-store",
    },
  });
}
