import { Settings as SettingsIcon, KeyRound, Bell, ShieldAlert, Globe } from "lucide-react";

import { requireOperator } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import { identityAccessState } from "@/lib/agents/identity-access";
import { Panel } from "@/components/instrument/instrument";
import { NavLink } from "@/components/loader/nav-link";
import { ClientSettingsForm } from "@/components/cyber/client-settings-form";

/*
 * Settings page, two scoped versions. The estate (operator) settings are operator-only and
 * never render on a client; the client settings are per-client and isolated. Secrets are
 * masked write-only (presence only, never the value, the same discipline as the agent
 * credentials). Every control shows its real current value, never a fabricated default;
 * changes are audited.
 */
export const dynamic = "force-dynamic";

// A masked secret readout: presence only, never the value (write-only discipline).
function secretPresence(envVar: string): { configured: boolean } {
  return { configured: Boolean(process.env[envVar] && String(process.env[envVar]).trim().length > 0) };
}

const Row = ({ k, v, tone }: { k: string; v: string; tone?: string }) => (
  <div className="font-mono flex flex-wrap items-baseline gap-x-3 px-5 py-2" style={{ fontSize: 11, borderTop: "1px solid var(--k-line)" }}>
    <span style={{ color: "var(--k-faint)", flex: "1 1 220px" }}>{k}</span>
    <span style={{ color: tone ?? "var(--k-text)" }}>{v}</span>
  </div>
);

export default async function SettingsPage() {
  const t = await requireOperator();
  const scope = await getActiveScope(t);

  if (scope.kind === "client") {
    // Client settings: per-client, isolated, editable. Real current values only.
    const client = await prisma.client.findFirst({ where: { id: scope.clientId, orgId: t.orgId }, select: { id: true, name: true, commerce: true, euMarket: true, criticality: true, credentialTestAuthorized: true, alertContact: true, assetValueUsd: true, annualRevenueUsd: true, sensitiveRecordCount: true, _count: { select: { sites: true } } } });
    if (!client) return <div className="font-mono px-5 py-6" style={{ fontSize: 12, color: "var(--k-faint)" }}>Client not found.</div>;
    return (
      <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-settings-page data-scope="client">
        <Panel icon={SettingsIcon} title={`Settings · ${client.name}`}>
          <div className="px-5 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
            These settings apply only to {client.name}. Changes are audited and never affect another client.
          </div>
          <ClientSettingsForm commerce={client.commerce} euMarket={client.euMarket} criticality={client.criticality} credentialTestAuthorized={client.credentialTestAuthorized} alertContact={client.alertContact} assetValueUsd={client.assetValueUsd} annualRevenueUsd={client.annualRevenueUsd} sensitiveRecordCount={client.sensitiveRecordCount} />
        </Panel>
        <Panel icon={Globe} title="Domains and sites">
          <div className="px-5 py-4 font-mono" style={{ fontSize: 12, color: "var(--k-sub)", lineHeight: 1.6 }}>
            {client._count.sites} site(s) on record. <NavLink href="/cybersecurity/domains" style={{ color: "var(--k-blue)" }}>verify and manage this client&apos;s domains</NavLink>, and <NavLink href="/websites" style={{ color: "var(--k-blue)" }}>manage its websites</NavLink>.
          </div>
        </Panel>
      </div>
    );
  }

  // Estate (operator) settings: operator-only, never rendered on a client. Honest readouts
  // of the real configuration; secrets masked (presence only, never the value).
  const argusDef = await prisma.agentDefinition.findFirst({ where: { orgId: t.orgId, agentId: "argus-core" }, select: { cadenceMinutes: true } });
  const cadence = argusDef?.cadenceMinutes ?? 1440;
  const identity = await identityAccessState(t.orgId);
  const wpscan = secretPresence("WPSCAN_API_TOKEN");
  const trivyRef = secretPresence("TRIVY_IMAGE_REF");
  const cronSecret = secretPresence("KORRITH_CRON_SECRET");
  const serviceToken = secretPresence("SERVICE_API_TOKEN");
  const loki = secretPresence("LOKI_URL");
  const mfaEnforced = identity ? identity.mfaEnforced : null;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-settings-page data-scope="estate">
      <Panel icon={SettingsIcon} title="Operator settings">
        <Row k="sweep cadence" v={`every ${cadence} minute${cadence === 1 ? "" : "s"} (argus-core)`} />
        <Row k="owner MFA enforcement" v={mfaEnforced == null ? "not assessed yet" : mfaEnforced ? "enforced" : "NOT enforced (identity-access reports this honestly)"} tone={mfaEnforced ? "var(--k-green)" : "var(--k-amber)"} />
        <Row k="report branding" v="Korrith logo on the PDF and PPTX" />
      </Panel>
      <Panel icon={KeyRound} title="Optional feed tokens (masked, write-only)">
        <div className="px-5 py-2 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)" }}>presence only, never the value; configured via the deployment environment</div>
        <Row k="WPSCAN_API_TOKEN" v={wpscan.configured ? "configured" : "not configured (CMS degrades to outdated-only)"} tone={wpscan.configured ? "var(--k-green)" : "var(--k-faint)"} />
        <Row k="TRIVY_IMAGE_REF" v={trivyRef.configured ? "configured" : "not configured (uses the running container)"} tone={trivyRef.configured ? "var(--k-green)" : "var(--k-faint)"} />
        <Row k="LOKI_URL (platform health)" v={loki.configured ? "configured" : "not configured (platform-health tiles read unavailable)"} tone={loki.configured ? "var(--k-green)" : "var(--k-faint)"} />
        <Row k="KORRITH_CRON_SECRET" v={cronSecret.configured ? "configured" : "not configured"} tone={cronSecret.configured ? "var(--k-green)" : "var(--k-faint)"} />
        <Row k="SERVICE_API_TOKEN" v={serviceToken.configured ? "configured" : "not configured"} tone={serviceToken.configured ? "var(--k-green)" : "var(--k-faint)"} />
      </Panel>
      <Panel icon={Bell} title="Alert delivery">
        <div className="px-5 py-4 font-mono" style={{ fontSize: 12, color: "var(--k-sub)", lineHeight: 1.6 }}>
          Alerts (cert expiry, a new high/critical finding, a score drop) fire through the configured dispatch channel and are recorded in-app. Per-client alert contacts are set on each client&apos;s settings.
        </div>
      </Panel>
      <Panel icon={ShieldAlert} title="Global authorization defaults">
        <Row k="weak-credential testing" v="OFF by default (a Layer 3 boundary); authorized per client in the client settings" tone="var(--k-amber)" />
        <Row k="host-agent enrollment" v="operator-issued, single-use tokens; managed on the Host Agents page" />
      </Panel>
    </div>
  );
}
