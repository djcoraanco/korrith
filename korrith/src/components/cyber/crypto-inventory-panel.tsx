import { Lock } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import type { CryptoInventory } from "@/lib/agents/crypto-inventory";

/*
 * Cryptographic inventory (crypto-inventory), a Layer 2 panel shared by both
 * profiles and the deepening of the Layer 1 quantum-readiness readout (crypto-probe).
 * Sections 1 (transport), 2 (certificates and keys) and 4 (quantum exposure) are
 * outside-in, so they render LIVE for a client's own domains now, exactly as
 * crypto-probe does. Section 3 (host-internal primitives) is read on the estate and
 * shows the honest roadmap state for a client until its host agent connects. No
 * fabrication: every value is read from the recorded transport data or a real host
 * signal, and an unreadable layer is marked unavailable, never clean. The post-quantum
 * remediation partner is never named.
 */

const faint = { fontSize: 11, color: "var(--k-faint)" } as const;
const mono = "font-mono";

function SectionLabel({ children }: { children: React.ReactNode }) {
  return (
    <div className={`${mono} px-5 pt-4 pb-2`} style={{ fontSize: 9, color: "var(--k-faint)", textTransform: "uppercase", letterSpacing: ".08em" }}>
      {children}
    </div>
  );
}

export function CryptoInventoryPanel({ inv }: { inv: CryptoInventory }) {
  const exposed = inv.quantum.exposed;
  return (
    <Panel icon={Lock} title="Cryptographic inventory (Layer 2)">
      <div className={`${mono} px-5 py-3`} style={{ ...faint, borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
        the consolidated cryptographic inventory, the Layer 2 deepening of the Layer 1 quantum-readiness readout. transport, certificates and keys, and quantum exposure are outside-in (live for these domains); host-internal primitives are read on the estate and roadmap for a client. it does not raise CVEs and does not duplicate the per-domain readout.
      </div>

      {/* Section 1: transport */}
      <SectionLabel>transport · TLS version, cipher, key exchange</SectionLabel>
      {inv.transport.length === 0 ? (
        <div className={`${mono} px-5 pb-3`} style={faint}>no transport signal yet for these domains</div>
      ) : (
        inv.transport.map((t) => (
          <div key={t.domain} className={`${mono} flex flex-wrap items-baseline gap-x-3 px-5 py-1.5`} style={{ fontSize: 11 }}>
            <span style={{ color: "var(--k-sub)", flex: "1 1 160px" }}>{t.domain}</span>
            <span style={{ color: "var(--k-text)" }}>{t.tlsVersion}</span>
            <span style={{ color: "var(--k-faint)" }}>{t.cipher}</span>
            <span style={{ color: "var(--k-faint)" }}>{t.keyExchange}</span>
          </div>
        ))
      )}

      {/* Section 2: certificates and keys */}
      <SectionLabel>certificates and keys · algorithm, signature, issuer, expiry</SectionLabel>
      {inv.certificates.length === 0 ? (
        <div className={`${mono} px-5 pb-3`} style={faint}>no certificate signal yet for these domains</div>
      ) : (
        inv.certificates.map((c) => (
          <div key={c.domain} className={`${mono} flex flex-wrap items-baseline gap-x-3 px-5 py-1.5`} style={{ fontSize: 11 }}>
            <span style={{ color: "var(--k-sub)", flex: "1 1 160px" }}>{c.domain}</span>
            <span style={{ color: "var(--k-text)" }}>{c.keyAlgorithm}</span>
            <span style={{ color: "var(--k-faint)" }} title="signature algorithm">{c.signatureAlgorithm}</span>
            <span style={{ color: /doubly/.test(c.quantumRelevance) ? "var(--k-amber)" : "var(--k-faint)" }} title="quantum relevance">{c.quantumRelevance}</span>
            <span style={{ color: "var(--k-faint)" }}>{c.issuer}</span>
            <span style={{ color: "var(--k-faint)" }}>exp {c.expiry}</span>
          </div>
        ))
      )}

      {/* Section 3: host-internal primitives */}
      <SectionLabel>crypto primitives · session signing, password hashing, at-rest</SectionLabel>
      {inv.primitives.state === "roadmap" ? (
        <div className={`${mono} px-5 pb-3`} style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.6 }}>
          host-internal, so session signing, password hashing and at-rest encryption need the installable client-host agent, which is on the roadmap. once that host connects, this section lights up live for this client automatically. no primitive is asserted until then.
        </div>
      ) : (
        inv.primitives.rows.map((r) => (
          <div key={r.name} className={`${mono} flex flex-wrap items-baseline gap-x-3 px-5 py-1.5`} style={{ fontSize: 11 }}>
            <span style={{ color: "var(--k-sub)", flex: "1 1 220px" }}>{r.name}</span>
            <span style={{ color: r.state === "unavailable" ? "var(--k-amber)" : "var(--k-text)" }}>{r.value}{r.state === "unavailable" ? " (unavailable, not clean)" : ""}</span>
          </div>
        ))
      )}

      {/* Section 4: quantum exposure */}
      <SectionLabel>quantum exposure</SectionLabel>
      <div className={`${mono} px-5 pb-4`} style={{ fontSize: 11, color: exposed ? "var(--k-amber)" : "var(--k-faint)", lineHeight: 1.6 }}>
        {exposed
          ? `${inv.quantum.classicalDomains} of ${inv.quantum.totalDomains} assessed domain${inv.quantum.totalDomains === 1 ? "" : "s"} negotiate classical (pre-quantum) cryptography, so recorded traffic is exposed to harvest-now-decrypt-later. ${inv.quantum.boundary} migration targets: ${inv.quantum.migrationTargets.keyEstablishment} for key establishment, ${inv.quantum.migrationTargets.signatures} for signatures.`
          : "no transport signal yet, so quantum exposure is not assessed (not a clean bill)."}
      </div>

      {/* Section 4b: prioritized quantum-readiness migration roadmap (ranked by exposure)
          and the partner-routing surface. Korrith assesses; the partner remediates. */}
      {inv.quantumReadiness.assets.length > 0 ? (
        <>
          <SectionLabel>quantum-readiness migration roadmap (ranked by exposure)</SectionLabel>
          <div className={`${mono} px-5 pb-1`} style={{ fontSize: 10, color: "var(--k-faint)" }}>{inv.quantumReadiness.timeline}. each asset scored on the PKI Consortium PQCMM maturity scale (1 not started to 5 post-quantum deployed).</div>
          {inv.quantumReadiness.assets.slice(0, 12).map((a, i) => (
            <div key={a.domain} className={`${mono} flex flex-wrap items-baseline gap-x-3 px-5 py-1`} style={{ fontSize: 11 }}>
              <span style={{ color: "var(--k-faint)", width: 18 }}>{i + 1}</span>
              <span style={{ color: "var(--k-sub)", flex: "1 1 160px" }}>{a.domain}</span>
              <span style={{ color: "var(--k-text)" }}>{a.keyAlgorithm} / {a.signatureAlgorithm}</span>
              <span style={{ color: "var(--k-faint)" }}>PQCMM L{a.maturityLevel}</span>
              <span style={{ color: a.exposureScore >= 120 ? "var(--k-amber)" : "var(--k-faint)" }}>exposure {a.exposureScore}</span>
            </div>
          ))}
          {/* PQC regulatory-deadline overlay + live migration clock. A reprioritization/urgency overlay
              only: every deadline is a real published, cited date; it moves no score or severity. */}
          {inv.quantumReadiness.deadlineOverlay.assessed ? (
            <>
              <SectionLabel>regulatory deadlines and migration clock</SectionLabel>
              <div className={`${mono} px-5 pb-1`} style={{ fontSize: 10, color: "var(--k-faint)" }}>time remaining to each published, cited deadline from the current date ({inv.quantumReadiness.deadlineOverlay.now}). urgency overlay only: it moves no score or severity.</div>
              {inv.quantumReadiness.deadlineOverlay.assets.filter((a) => a.daysRemaining != null).slice(0, 12).map((a) => (
                <div key={`dl-${a.domain}`} className={`${mono} flex flex-wrap items-baseline gap-x-3 px-5 py-1`} style={{ fontSize: 11 }}>
                  <span style={{ color: "var(--k-sub)", flex: "1 1 160px" }}>{a.domain}</span>
                  <span style={{ color: "var(--k-faint)" }}>{a.nearestSource}</span>
                  <span style={{ color: a.urgency === "overdue" || a.urgency === "urgent" ? "var(--k-amber)" : "var(--k-text)" }}>{a.daysRemaining != null && a.daysRemaining >= 0 ? `${a.daysRemaining}d` : "overdue"} ({a.urgency})</span>
                </div>
              ))}
              <div className={`${mono} px-5 pb-2`} style={{ fontSize: 10, color: "var(--k-faint)" }}>cited: {inv.quantumReadiness.deadlineOverlay.citations.map((c) => `${c.source} (${c.label})`).join("; ")}. no deadline is invented.</div>
            </>
          ) : null}
          <div className={`${mono} px-5 py-3`} style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }} data-pq-partner-routing>
            {inv.quantumReadiness.partner.line} Partner: {inv.quantumReadiness.partner.name}, {inv.quantumReadiness.partner.terms}.
          </div>
        </>
      ) : null}
    </Panel>
  );
}
