import { requireOperator } from "@/lib/tenant";
import { getExecutedAgreementPdf } from "@/lib/agents/host-agent";

/*
 * Download the executed Host Agent Authorization Agreement PDF for an authorization. Operator only
 * and tenant-scoped: it streams the PDF stored against the authorization on countersign. There is
 * no paper path; this stored document is the executed agreement. A 404 until it has been generated
 * (the authorization is active), so nothing is ever fabricated.
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function slug(s: string): string {
  return s.replace(/[^a-z0-9]+/gi, "-").replace(/^-+|-+$/g, "").toLowerCase() || "agreement";
}

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const tenant = await requireOperator();
  if (tenant.role !== "owner" && tenant.role !== "admin") {
    return new Response("Only an operator can download the executed agreement.", { status: 403, headers: { "content-type": "text/plain" } });
  }
  const { id } = await params;
  const doc = await getExecutedAgreementPdf(tenant.orgId, id);
  if (!doc) {
    return new Response("No executed agreement on file for this authorization yet.", { status: 404, headers: { "content-type": "text/plain" } });
  }
  const filename = `KOR-agreement-${slug(doc.engagementRef)}.pdf`;
  return new Response(doc.pdf as unknown as BodyInit, {
    headers: {
      "content-type": "application/pdf",
      "content-disposition": `attachment; filename="${filename}"`,
      "cache-control": "no-store",
    },
  });
}
