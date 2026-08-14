import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { ClientCybersecurity } from "@/components/cyber/client-cyber";
import { EstateCybersecurity } from "@/components/cyber/estate-cyber";

/*
 * Cybersecurity, profile aware. It reuses the existing estate/client profile
 * scope and the existing data sources (insights, site-posture events, the
 * platform telemetry). A client profile renders the external-assessment layout
 * scoped to that client; the estate renders the portfolio roll-up. No fabricated
 * data: every value is real or an explicit honest state.
 */
export default async function CybersecurityPage() {
  const tenant = await requireTenant();
  const scope = await getActiveScope(tenant.orgId);

  if (scope.kind === "client") {
    return (
      <ClientCybersecurity orgId={tenant.orgId} clientId={scope.clientId} clientName={scope.clientName} />
    );
  }
  return <EstateCybersecurity orgId={tenant.orgId} orgName={tenant.orgName} />;
}
