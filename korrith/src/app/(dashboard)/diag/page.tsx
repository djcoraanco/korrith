import { redirect } from "next/navigation";
import { Bug } from "lucide-react";

import { requireOperator } from "@/lib/tenant";
import { getRawMonarx } from "@/lib/hostinger";
import { Panel } from "@/components/instrument/instrument";

/*
 * Temporary owner-only diagnostic. Renders the raw Monarx (malware) response from
 * the Hostinger API verbatim and pretty printed, so the exact field names and
 * structure can be read (last-scan end timestamp, scanned count, threats, and
 * whether there are separate in-progress vs last-completed objects). Secrets are
 * redacted. Not in the sidebar; owner only; meant to be deleted once the mapping
 * is confirmed.
 */
export const dynamic = "force-dynamic";

export default async function DiagPage() {
  const tenant = await requireOperator();
  if (tenant.role !== "owner") redirect("/dashboard");

  const raw = await getRawMonarx();
  const state = raw.error ? "error" : raw.ok ? "ok" : "no data";
  const stateColor = state === "error" ? "var(--k-red)" : state === "ok" ? "var(--k-green)" : "var(--k-amber)";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <Panel
        icon={Bug}
        title="Hostinger malware (Monarx) raw response"
        right={
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
            owner only · temporary
          </span>
        }
      >
        <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", padding: "12px 16px", lineHeight: 1.6 }}>
          Live, uncached response straight from <span style={{ color: "var(--k-text)" }}>GET /api/vps/v1/virtual-machines/&#123;id&#125;/monarx</span>.
          Secret-looking keys are redacted. Read the real field names here, then we map them.
          <div style={{ marginTop: 6, color: "var(--k-faint)" }}>
            vm {raw.vmId ?? "not resolved"} · fetched {raw.fetchedAt}
            {raw.configured ? "" : " · HOSTINGER_API_TOKEN not set"}
            {" · "}
            <span style={{ color: stateColor }}>{state}</span>
          </div>
        </div>

        {raw.error ? (
          <div className="font-mono" style={{ fontSize: 12, color: "var(--k-red)", padding: "0 16px 16px" }}>
            {raw.error}
          </div>
        ) : (
          <pre
            className="font-mono"
            style={{
              margin: "0 16px 16px",
              background: "var(--k-ink)",
              border: "1px solid var(--k-line)",
              color: "var(--k-text)",
              fontSize: 12,
              lineHeight: 1.5,
              padding: 12,
              overflowX: "auto",
              whiteSpace: "pre",
            }}
          >
            {JSON.stringify(raw.data, null, 2)}
          </pre>
        )}
      </Panel>
    </div>
  );
}
