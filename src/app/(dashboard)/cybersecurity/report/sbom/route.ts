import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { latestSbomDocument } from "@/lib/agents/sbom";
import { slug } from "@/lib/report/model";

/*
 * The estate's real software bill of materials, exported as a CycloneDX JSON
 * artifact a client or auditor can consume. It serves the exact CycloneDX document
 * the SBOM capability generated with Trivy (estate-own software, estate-only): there
 * is nothing to fabricate for a client without host data, so a client scope and an
 * estate with no generated SBOM both return an honest unavailable, never a made-up
 * bill of materials.
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  const tenant = await requireTenant();
  const active = await getActiveScope(tenant.orgId);

  // The SBOM is the estate's own component inventory. A client profile has no host
  // data of its own (the client-host agent is roadmap), so there is no SBOM to
  // export: an honest 404, never an estate SBOM leaked into a client context.
  if (active.kind === "client") {
    return new Response("No SBOM available for a client profile: the client-host inventory agent is on the roadmap. Switch to the estate profile to export the estate SBOM.", {
      status: 404,
      headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
    });
  }

  const bom = await latestSbomDocument(tenant.orgId);
  if (!bom) {
    return new Response("No SBOM has been generated yet, or the inventory scanner could not run. Run a sweep on the estate so Trivy produces the component inventory, then export.", {
      status: 404,
      headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
    });
  }

  const date = new Date().toISOString().slice(0, 10);
  const filename = `KOR-${date}-${slug(tenant.orgName)}-sbom.cdx.json`;
  return new Response(JSON.stringify(bom, null, 2), {
    headers: {
      "content-type": "application/vnd.cyclonedx+json",
      "content-disposition": `attachment; filename="${filename}"`,
      "cache-control": "no-store",
    },
  });
}
