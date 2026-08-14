import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { slug } from "@/lib/report/model";
import { htmlToPdf } from "@/lib/report/pdf";
import { buildEvidencePack, renderEvidencePackHtml, frameworkFromSlug, EVIDENCE_PACK_FRAMEWORKS, frameworkSlug } from "@/lib/agents/compliance-evidence-pack";

/*
 * A framework-specific, auditor-ready compliance evidence pack as a downloadable PDF, profile aware. It
 * packages the scope-bound Phase 6 validated-exposure ledger into the selected framework's control
 * references (mapping-not-certification, honest-empty gaps), then prints it with headless Chromium.
 *
 * Pick the framework with ?framework=<slug> (soc2 | iso27001 | pci-dss | hipaa). The pack is scoped to
 * the caller's active profile, so a client downloads only their own validated evidence (client-boundary).
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const tenant = await requireTenant();
  const active = await getActiveScope(tenant);
  const scope = active.kind === "client" ? { kind: "client" as const, clientId: active.clientId, clientName: active.clientName } : { kind: "estate" as const };

  const url = new URL(request.url);
  const slugParam = (url.searchParams.get("framework") ?? "").trim();
  const framework = frameworkFromSlug(slugParam);
  if (!framework) {
    return new Response(`Unknown framework "${slugParam}". Use one of: ${EVIDENCE_PACK_FRAMEWORKS.map((f) => frameworkSlug(f)).join(", ")}.`, { status: 400, headers: { "content-type": "text/plain" } });
  }

  const pack = await buildEvidencePack(tenant.orgId, scope, framework);
  const html = renderEvidencePackHtml(pack, { orgName: tenant.orgName, generatedAt: new Date().toISOString().slice(0, 10) });

  try {
    const pdf = await htmlToPdf(html);
    const filename = `KOR-evidence-${pack.slug}-${slug(pack.scopeLabel)}.pdf`;
    return new Response(pdf as unknown as BodyInit, {
      headers: {
        "content-type": "application/pdf",
        "content-disposition": `attachment; filename="${filename}"`,
        "cache-control": "no-store",
      },
    });
  } catch (e) {
    const message = e instanceof Error ? e.message : "could not render PDF";
    return new Response(`Evidence pack generation failed: ${message}`, { status: 500, headers: { "content-type": "text/plain" } });
  }
}
