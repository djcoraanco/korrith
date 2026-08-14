import { Atom, ShieldQuestion } from "lucide-react";

import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { quantumReadinessForScope } from "@/lib/crypto-probe";
import { Panel } from "@/components/instrument/instrument";

/*
 * Quantum Readiness (crypto-probe). A Layer 1 outside-in readout derived only from
 * the transport (TLS) data the site-posture check already records per domain. Live
 * in BOTH profiles, scoped to the caller's domains (a client sees only its own).
 * It is an ASSESSMENT that documents harvest-now-decrypt-later exposure, never a
 * quantum-resistance certification, and it does NOT move the security posture score.
 */
export default async function QuantumPage() {
  const t = await requireTenant();
  const scope = await getActiveScope(t.orgId);
  const qr = await quantumReadinessForScope(t.orgId, scope);

  const statusColor = qr.status === "exposed" ? "var(--k-amber)" : "var(--k-faint)";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <Panel
        icon={Atom}
        title="Quantum Readiness"
        right={
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
            {qr.scopeLabel}
          </span>
        }
      >
        <div style={{ padding: "14px 16px", display: "flex", flexDirection: "column", gap: 10 }}>
          <span
            className="font-mono"
            data-qr-status={qr.status}
            style={{ fontSize: 13, color: statusColor, display: "flex", alignItems: "center", gap: 8 }}
          >
            <span style={{ width: 7, height: 7, borderRadius: 9, background: statusColor }} />
            {qr.headline}
          </span>
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", lineHeight: 1.5 }}>
            Migration targets (NIST PQC): key establishment {qr.migrationTargets.keyEstablishment}; signatures{" "}
            {qr.migrationTargets.signatures}.
          </span>
          {/* Honesty boundary, verbatim intent. */}
          <span
            className="font-mono"
            data-qr-boundary=""
            style={{ fontSize: 10.5, color: "var(--k-faint)", lineHeight: 1.5, borderTop: "1px solid var(--k-line)", paddingTop: 9 }}
          >
            {qr.boundary} Quantum readiness is a separate readiness dimension and does not change the security posture score.
          </span>
        </div>
      </Panel>

      <Panel
        icon={ShieldQuestion}
        title="Per-domain transport crypto"
        right={
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
            {qr.assessedDomains} of {qr.totalDomains} assessed
          </span>
        }
      >
        {!qr.enough ? (
          <div className="px-5 py-8 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
            Not enough transport signal yet. Assess a domain (run a sweep) to read its quantum exposure.
          </div>
        ) : (
          qr.readouts.map((d, i) => (
            <div
              key={d.domain}
              className="font-mono"
              style={{ padding: "12px 16px", borderTop: i > 0 ? "1px solid var(--k-line)" : "none", display: "flex", flexDirection: "column", gap: 6 }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                <span style={{ fontSize: 13, color: "var(--k-text)", flex: "1 1 200px" }}>{d.domain}</span>
                <span style={{ fontSize: 10, color: d.status === "exposed" ? "var(--k-amber)" : "var(--k-faint)" }}>
                  {d.statusLine}
                </span>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 6, fontSize: 11 }}>
                <Field label="TLS" field={d.tlsVersion} />
                <Field label="Key exchange" field={d.keyExchange} />
                <Field label="Certificate key" field={d.certificate} />
                <Field label="Signature alg" field={d.signatureAlgorithm} />
              </div>
            </div>
          ))
        )}
      </Panel>
    </div>
  );
}

function Field({ label, field }: { label: string; field: { value: string; assessed: boolean } }) {
  return (
    <span style={{ color: "var(--k-faint)" }}>
      {label}: <span style={{ color: field.assessed ? "var(--k-sub)" : "var(--k-faint)" }}>{field.value}</span>
    </span>
  );
}
