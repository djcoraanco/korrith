import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { slug } from "@/lib/report/model";
import { auditEvidenceForScope } from "@/lib/agents/audit-evidence";

/*
 * X3 -- the exportable audit-evidence bundle for GRC ingestion. It emits the per-control evidence bundle
 * (state + linked validated-finding proof references) as machine-readable JSON, scoped to the caller's active
 * profile (a client exports only its own validated evidence -- client-boundary). Korrith is the evidence
 * LAYER: this feeds a GRC platform, it is not a GRC platform. Read-only; no workflow, no policy management.
 *
 * Only ?format=json is emitted today (the machine-readable bundle). The evidence is EVIDENCE toward controls,
 * never a certification or a statement that a control is satisfied -- the bundle carries that disclaimer.
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const tenant = await requireTenant();
  const active = await getActiveScope(tenant);
  const scope = active.kind === "client" ? { kind: "client" as const, clientId: active.clientId, clientName: active.clientName } : { kind: "estate" as const };

  const url = new URL(request.url);
  const format = (url.searchParams.get("format") ?? "json").trim().toLowerCase();
  if (format !== "json") {
    return new Response(`Unsupported format "${format}". Only ?format=json (the GRC evidence bundle) is available.`, { status: 400, headers: { "content-type": "text/plain" } });
  }

  const audit = await auditEvidenceForScope(tenant.orgId, scope);
  const filename = `KOR-audit-evidence-${slug(audit.scopeLabel)}.json`;
  return new Response(JSON.stringify(audit.grcBundle, null, 2), {
    headers: {
      "content-type": "application/json",
      "content-disposition": `attachment; filename="${filename}"`,
      "cache-control": "no-store",
    },
  });
}
