import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { buildCbom } from "@/lib/agents/cbom";
import { slug } from "@/lib/report/model";

/*
 * The Cryptographic Bill of Materials (CBOM), exported as a CycloneDX 1.6 JSON artifact a client or
 * auditor can consume, the crypto analogue of the SBOM export. Unlike the SBOM (estate-own software),
 * the crypto inventory is outside-in and live on BOTH profiles (transport, certificates, keys), so the
 * CBOM is served for the active scope. An empty inventory exports an honest, valid-but-empty CBOM,
 * never a fabricated one.
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  const tenant = await requireTenant();
  const active = await getActiveScope(tenant);
  const cbom = await buildCbom(tenant.orgId, active);
  const date = new Date().toISOString().slice(0, 10);
  const label = active.kind === "client" ? slug(active.clientName) : "estate";
  const filename = `KOR-${date}-${label}-cbom.cdx.json`;
  return new Response(JSON.stringify(cbom.cyclonedx, null, 2), {
    headers: {
      "content-type": "application/vnd.cyclonedx+json",
      "content-disposition": `attachment; filename="${filename}"`,
      "cache-control": "no-store",
    },
  });
}
