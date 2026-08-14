import { Atom, ShieldQuestion, Clock, Boxes, Workflow, Download, CalendarClock, Gauge, KeyRound } from "lucide-react";

import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { quantumReadinessForScope } from "@/lib/crypto-probe";
import { hndlForScope, hndlPortfolio } from "@/lib/agents/hndl-exposure";
import { buildCbom, cbomFleet, CRYPTO_ASSET_SOURCES, cryptoAgilityIndex } from "@/lib/agents/cbom";
import { migrationProgress, migrationFleetBoard } from "@/lib/agents/pqc-migration";
import { pqcDeadlineClockForScope } from "@/lib/agents/pqc-deadline";
import { ownAttestationPqReadiness } from "@/lib/agents/posture-attestation";
import { codeSigningReadiness } from "@/lib/agents/sbom";
import { Panel } from "@/components/instrument/instrument";

/*
 * Quantum Net -- the consolidated quantum surface. It COMPOSES the existing, already-working quantum
 * capabilities on one page (adds no new capability logic): the crypto map (the crypto-probe per-domain
 * transport readout), harvest-now-decrypt-later exposure (forward-dated as a window with stated assumptions),
 * the cryptographic bill of materials (CBOM, with a CycloneDX export), and post-quantum migration progress
 * (closed only on a real re-proof). Live in BOTH profiles: a client sees its own detail; the estate sees the
 * fleet migration board and the cross-client crypto-debt ranking, COUNTS ONLY (no client's crypto detail
 * crosses). Every reading is an ASSESSMENT, never a certification, honest-empty / honest-unavailable where the
 * signal is not there (never a fabricated all-clear or a false-precise date), and it moves NO posture score.
 */
export default async function QuantumPage() {
  const t = await requireTenant();
  const scope = await getActiveScope(t);
  const qr = await quantumReadinessForScope(t.orgId, scope);

  // Crypto migration reads (SURFACING ONLY): existing functions, rendered honestly. On the estate the panels show
  // the portfolio roll-ups (counts only, no single client's crypto detail); a client shows its own detail.
  const isEstate = scope.kind === "estate";
  const hndl = isEstate ? null : await hndlForScope(t.orgId, scope);
  const hndlRoll = isEstate ? await hndlPortfolio(t.orgId) : null;
  const cbom = isEstate ? null : await buildCbom(t.orgId, scope);
  const cbomRoll = isEstate ? await cbomFleet(t.orgId) : null;
  const mig = isEstate ? null : await migrationProgress(t.orgId, scope);
  const migRoll = isEstate ? await migrationFleetBoard(t.orgId) : null;
  // Q1 -- per-client PQC regulatory-deadline clock (derive-on-read). CLIENT = its own frameworks; ESTATE =
  // per-framework counts across active clients (counts only). Load-bearing: an unknown framework is rendered
  // distinctly and NEVER as a countdown (see the panel below).
  const clock = await pqcDeadlineClockForScope(t.orgId, scope);
  const NOW_MS = Date.parse(clock.now);
  // Q3 readiness reads (SURFACING ONLY). Q3a: the crypto-agility INDEX over this scope's CBOM (estate builds
  // the operator's aggregate CBOM -- platform-level, no single client's crypto detail). Q3b/Q3c are org-level
  // readiness descriptors (the operator's own attestation key + code-signing), the same on both scopes.
  const cbomForAgility = isEstate ? await buildCbom(t.orgId, scope) : cbom;
  const agilityIx = cbomForAgility ? cryptoAgilityIndex(cbomForAgility.assets) : null;
  const attPq = await ownAttestationPqReadiness(t.orgId);
  const codeSign = await codeSigningReadiness(t.orgId);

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

      {/* Forward-dated harvest-now-decrypt-later exposure. */}
      <Panel icon={Clock} title="Harvest-now-decrypt-later exposure" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>assessment, not a break</span>}>
        {isEstate ? (
          <div className="px-4 py-3 font-mono" style={{ fontSize: 11.5, color: "var(--k-sub)", lineHeight: 1.6 }}>
            {hndlRoll && hndlRoll.clientsWithExposure > 0 ? (
              <>
                <div style={{ color: "var(--k-amber)" }}>{hndlRoll.clientsWithExposure} of {hndlRoll.clientCount} client{hndlRoll.clientCount === 1 ? "" : "s"} carry HNDL exposure ({hndlRoll.totalExposedFlows} exposed flow{hndlRoll.totalExposedFlows === 1 ? "" : "s"}).</div>
                {hndlRoll.soonestExposureWindow && <div style={{ color: "var(--k-faint)" }}>Soonest exposure window: roughly {hndlRoll.soonestExposureWindow.fromYear} to {hndlRoll.soonestExposureWindow.toYear} (NIST IR 8547 / CNSA 2.0). Portfolio counts only; switch to a client to see its flows.</div>}
              </>
            ) : (
              <span style={{ color: "var(--k-faint)" }}>No client carries a forward-dated HNDL exposure (a vulnerable channel reaching long-lived crown-jewel data). Honest-empty, no manufactured scare.</span>
            )}
          </div>
        ) : hndl && (hndl.exposedCount > 0 || hndl.assetExposedCount > 0) ? (
          <>
            {hndl.flows.filter((f) => f.state === "exposed").map((f, i) => (
            <div key={f.siteId} className="font-mono" style={{ padding: "12px 16px", borderTop: i > 0 ? "1px solid var(--k-line)" : "none", display: "flex", flexDirection: "column", gap: 5, fontSize: 11.5 }}>
              <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
                <span style={{ color: "var(--k-text)", flex: "1 1 200px" }}>{f.domain}</span>
                <span style={{ color: "var(--k-amber)" }}>exposed by roughly {f.exposureWindow!.fromYear} to {f.exposureWindow!.toYear}</span>
              </div>
              <div style={{ color: "var(--k-faint)", lineHeight: 1.5 }}>{f.rationale}</div>
              <ul style={{ color: "var(--k-faint)", fontSize: 10.5, lineHeight: 1.5, margin: 0, paddingLeft: 16 }}>{f.assumptions.map((a, j) => <li key={j}>{a}</li>)}</ul>
            </div>
            ))}
            {/* Non-website crown-jewel asset flows (Phase C2a), composed over a grounded edge to a real
                vulnerable channel. Each carries its honest edge grade: operator-declared = candidate,
                evidence-observed = stronger. Never a verified data-flow when the edge is only declared. */}
            {hndl.assetFlows.filter((f) => f.state === "exposed").map((f, i) => (
            <div key={`asset:${f.assetId}:${f.reachedSiteId}`} className="font-mono" style={{ padding: "12px 16px", borderTop: (hndl.exposedCount > 0 || i > 0) ? "1px solid var(--k-line)" : "none", display: "flex", flexDirection: "column", gap: 5, fontSize: 11.5 }}>
              <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
                <span style={{ color: "var(--k-text)", flex: "1 1 200px" }}>{f.assetName} <span style={{ color: "var(--k-faint)", fontSize: 10.5 }}>({f.assetType}) {"->"} {f.reachedDomain}</span></span>
                <span style={{ fontSize: 10, color: f.edgeGrade === "observed" ? "var(--k-cyan)" : "var(--k-amber)", border: "1px solid var(--k-line)", padding: "1px 6px", borderRadius: 3 }}>
                  {f.edgeGrade === "observed" ? "observed data-flow" : "operator-declared (candidate)"}
                </span>
                <span style={{ color: "var(--k-amber)" }}>exposed by roughly {f.exposureWindow!.fromYear} to {f.exposureWindow!.toYear}</span>
              </div>
              <div style={{ color: "var(--k-faint)", lineHeight: 1.5 }}>{f.rationale}</div>
              <ul style={{ color: "var(--k-faint)", fontSize: 10.5, lineHeight: 1.5, margin: 0, paddingLeft: 16 }}>{f.assumptions.map((a, j) => <li key={j}>{a}</li>)}</ul>
            </div>
            ))}
          </>
        ) : (
          <div className="px-5 py-7 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
            No forward-dated HNDL exposure: no quantum-vulnerable channel reaches long-lived crown-jewel data with a stated data-sensitivity lifetime. Honest-empty, never a fabricated date.
          </div>
        )}
      </Panel>

      {/* Cryptographic Bill of Materials (CBOM) with the CycloneDX export. */}
      <Panel
        icon={Boxes}
        title="Cryptographic Bill of Materials (CBOM)"
        right={
          <a href="/cybersecurity/report/cbom" className="font-mono" style={{ fontSize: 11, color: "var(--k-cyan, var(--k-sub))", display: "inline-flex", alignItems: "center", gap: 5, textDecoration: "none" }}>
            <Download size={12} /> CycloneDX
          </a>
        }
      >
        {isEstate ? (
          <div data-cbom data-scope="estate">
            {cbomRoll ? (
              <>
                <div className="px-4 py-3 font-mono" style={{ fontSize: 11.5, color: "var(--k-sub)", lineHeight: 1.6 }}>
                  <div>{cbomRoll.clientsWithDebt} of {cbomRoll.clientCount} client{cbomRoll.clientCount === 1 ? "" : "s"} carry pre-quantum crypto debt ({cbomRoll.totalClassicalAssets} classical asset{cbomRoll.totalClassicalAssets === 1 ? "" : "s"}).</div>
                  <div data-cbom-bysource style={{ color: "var(--k-faint)" }}>Discovered by source (fleet counts, no client detail): {CRYPTO_ASSET_SOURCES.filter((s) => cbomRoll.bySource[s] > 0).map((s) => `${s} ${cbomRoll.bySource[s]}`).join(" · ") || "no crypto assets discovered fleet-wide yet"}.</div>
                </div>
                <div className="px-4 py-2 font-mono" style={{ fontSize: 10.5, borderTop: "1px solid var(--k-line)", lineHeight: 1.7 }}>
                  <span style={{ color: "var(--k-faint)" }}>Not read (honest-unavailable, never counted clean):</span>
                  {cbomRoll.unavailableSources.map((u, i) => <div key={i} data-cbom-unavailable style={{ color: "var(--k-amber)" }}>✗ {u.name} — <span style={{ color: "var(--k-faint)" }}>{u.reason}</span></div>)}
                </div>
              </>
            ) : <span className="px-4 py-3 font-mono" style={{ fontSize: 11.5, color: "var(--k-faint)" }}>No fleet crypto inventory yet.</span>}
          </div>
        ) : cbom ? (
          <div data-cbom data-scope="client">
            {cbom.empty ? (
              <div className="px-4 py-3 font-mono" data-cbom-empty style={{ fontSize: 11.5, color: "var(--k-faint)", lineHeight: 1.7 }}>No crypto asset could be read for this scope yet (honest-empty). This is often the correct state: the source-code, dependency, config and secret producers record at the estate level, so a client CBOM leans on transport and the not-read sources below. Not read never means none found.</div>
            ) : (
              <div className="px-4 py-3 font-mono" style={{ fontSize: 11.5, color: "var(--k-sub)", lineHeight: 1.7 }}>
                <div>{cbom.assets.length} crypto asset{cbom.assets.length === 1 ? "" : "s"}; {cbom.classicalCount} pre-quantum (classical).</div>
                <div style={{ color: "var(--k-faint)" }}>PQC migration status: deprecated-by-2030 {cbom.byStatus["deprecated-by-2030"]}, disallowed-by-2035 {cbom.byStatus["disallowed-by-2035"]}, classical {cbom.byStatus.classical}, pqc-target {cbom.byStatus["pqc-target"]}.</div>
                <div>Crypto agility: {cbom.agility.state === "assessed" ? `${cbom.agility.band} (${cbom.agility.rationale})` : "honest-unavailable (no inventory to assess)"}.</div>
                <div data-cbom-bysource style={{ color: "var(--k-faint)" }}>Discovered by source: {CRYPTO_ASSET_SOURCES.filter((s) => cbom.bySource[s] > 0).map((s) => `${s} ${cbom.bySource[s]}`).join(" · ")}.</div>
              </div>
            )}
            {!cbom.empty && cbom.assets.slice(0, 14).map((a) => (
              <div key={a.ref} data-cbom-asset className="font-mono" style={{ display: "flex", flexWrap: "wrap", gap: 8, padding: "6px 16px", borderTop: "1px solid var(--k-line)", fontSize: 10.5 }}>
                <span style={{ color: "var(--k-text)", flex: "1 1 240px", minWidth: 0 }}>{a.name}</span>
                <span data-cbom-asset-sources style={{ color: "var(--k-cyan, var(--k-sub))" }}>{a.sources.join(" + ")}</span>
                <span style={{ color: a.classical ? "var(--k-amber)" : "var(--k-faint)" }}>{a.pqcMigrationStatus}</span>
              </div>
            ))}
            {/* ALWAYS: the not-read sources, distinct from a wired-source zero. */}
            <div className="px-4 py-2 font-mono" style={{ fontSize: 10.5, borderTop: "1px solid var(--k-line)", lineHeight: 1.7 }}>
              <span style={{ color: "var(--k-faint)" }}>Not read (honest-unavailable, never counted clean):</span>
              {cbom.unavailable.map((u, i) => <div key={i} data-cbom-unavailable style={{ color: "var(--k-amber)" }}>✗ {u.name} — <span style={{ color: "var(--k-faint)" }}>{u.reason}</span></div>)}
            </div>
          </div>
        ) : (
          <div className="px-5 py-7 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>No crypto inventory could be read for this scope yet.</div>
        )}
      </Panel>

      {/* Post-quantum migration assurance loop progress. */}
      <Panel icon={Workflow} title="Post-quantum migration progress" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>closed only on a real re-proof</span>}>
        {isEstate ? (
          <div className="px-4 py-3 font-mono" style={{ fontSize: 11.5, color: "var(--k-sub)", lineHeight: 1.6 }}>
            {migRoll && migRoll.totalItems > 0 ? (
              <>
                <div>Portfolio {migRoll.portfolioPercentMigrated}% migrated ({migRoll.totalMigrated} of {migRoll.totalItems} items); {migRoll.clientsWithDebt} client{migRoll.clientsWithDebt === 1 ? "" : "s"} with debt, {migRoll.furthestBehindCount} furthest behind.</div>
                <div style={{ color: "var(--k-faint)" }}>Fleet board, counts only. Switch to a client to see its migration items and re-proofs.</div>
              </>
            ) : <span style={{ color: "var(--k-faint)" }}>Nothing routed for migration yet. Honest-empty.</span>}
          </div>
        ) : mig && mig.total > 0 ? (
          <div>
            <div className="px-4 py-3 font-mono" style={{ fontSize: 11.5, color: "var(--k-sub)" }}>{mig.percentMigrated}% migrated ({mig.migrated} of {mig.total} items); each closure carries a real re-proof, never the handoff alone.</div>
            {mig.items.map((it, i) => (
              <div key={i} className="font-mono" style={{ padding: "10px 16px", borderTop: "1px solid var(--k-line)", display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center", fontSize: 11 }}>
                <span style={{ color: "var(--k-text)", flex: "1 1 220px" }}>{it.domain} · {it.algorithm}</span>
                <span style={{ color: it.status === "migrated" ? "var(--k-green)" : "var(--k-amber)" }}>{it.status}</span>
                {it.status === "migrated" && it.reproofAlgorithm && <span style={{ color: "var(--k-faint)", fontSize: 10.5 }}>re-proven: {it.reproofAlgorithm}</span>}
              </div>
            ))}
          </div>
        ) : (
          <div className="px-5 py-7 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>Nothing routed for migration yet. Honest-empty until a vulnerable-crypto subset is routed.</div>
        )}
      </Panel>

      {/* Q1 -- PQC regulatory-deadline clock. LOAD-BEARING render rule (anti-FUD, visual): status DOMINATES, not
          the date. applicable = amber, with the dated deadline + days-remaining + cited source; not-applicable =
          faint/neutral; unknown = a DISTINCT "unknown — not asserted" row whose date is reference-only, NEVER a
          countdown and NEVER styled as binding. An unknown framework can never read as a deadline you must meet. */}
      <Panel icon={CalendarClock} title="PQC regulatory-deadline clock" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>applicability on a recorded basis only</span>}>
        {clock.scope === "client" ? (
          <div>
            <div className="px-4 py-3 font-mono" style={{ fontSize: 11.5, color: "var(--k-sub)", lineHeight: 1.6 }}>
              {clock.frameworks.filter((f) => f.status === "applicable").length > 0 ? (
                <>{clock.frameworks.filter((f) => f.status === "applicable").length} framework{clock.frameworks.filter((f) => f.status === "applicable").length === 1 ? "" : "s"} bind this client on a recorded basis (amber, with a dated deadline and its cited source). The rest are not-applicable or unknown — <span style={{ color: "var(--k-text)" }}>an unknown framework is not a deadline you must meet</span>.</>
              ) : (
                <>No PQC regulatory deadline binds this client on a recorded basis. Honest — not a fabricated urgency, and <span style={{ color: "var(--k-text)" }}>not an all-clear</span>: the unknown-basis frameworks below are unknown, not cleared.</>
              )}
            </div>
            {clock.frameworks.map((f) => {
              const days = f.status === "applicable" && f.date ? Math.ceil((Date.parse(f.date) - NOW_MS) / 86_400_000) : null;
              const applicable = f.status === "applicable";
              const unknown = f.status === "unknown";
              return (
                <div
                  key={f.id}
                  data-pqc-framework
                  data-pqc-status={f.status}
                  className="font-mono"
                  style={{
                    padding: "10px 16px",
                    borderTop: "1px solid var(--k-line)",
                    borderLeft: unknown ? "2px dashed var(--k-line)" : "2px solid transparent",
                    display: "flex",
                    gap: 10,
                    flexWrap: "wrap",
                    alignItems: "baseline",
                    fontSize: 11,
                    opacity: applicable ? 1 : 0.82,
                  }}
                >
                  <span style={{ color: applicable ? "var(--k-text)" : "var(--k-sub)", flex: "1 1 240px", minWidth: 0 }}>{f.name}</span>
                  {/* Status DOMINATES. applicable = amber + countdown; not-applicable = faint; unknown = distinct, italic, NO countdown. */}
                  {applicable ? (
                    <span style={{ color: "var(--k-amber)", fontWeight: 600 }}>applicable{days != null ? ` · ${days} day${days === 1 ? "" : "s"}` : ""}</span>
                  ) : unknown ? (
                    <span style={{ color: "var(--k-sub)", fontStyle: "italic" }}>unknown — not asserted</span>
                  ) : (
                    <span style={{ color: "var(--k-faint)" }}>not applicable</span>
                  )}
                  {/* Deadline column: a live dated deadline ONLY when applicable; otherwise the date is reference text, never a countdown. */}
                  {applicable && f.date ? (
                    <span style={{ flex: "1 1 200px", color: "var(--k-amber)" }}>by {f.date} <span style={{ color: "var(--k-faint)" }}>· {f.source}</span></span>
                  ) : f.date ? (
                    <span style={{ flex: "1 1 200px", color: "var(--k-faint)" }}>ref: {f.date} (not a deadline for you)</span>
                  ) : (
                    <span style={{ flex: "1 1 200px", color: "var(--k-faint)" }}>—</span>
                  )}
                  <span style={{ flexBasis: "100%", color: "var(--k-faint)", fontSize: 10 }}>{f.basis}</span>
                </div>
              );
            })}
          </div>
        ) : (
          <div>
            <div className="px-4 py-3 font-mono" style={{ fontSize: 11.5, color: "var(--k-sub)", lineHeight: 1.6 }}>
              Per-framework applicability across active clients, <span style={{ color: "var(--k-text)" }}>counts only</span> — no single client's flags or detail cross the boundary. An unknown count (FIPS 140-2, CNSA 2.0) is applicability that is not recorded, not a must-comply.
            </div>
            {clock.frameworkCounts.map((f) => (
              <div key={f.id} data-pqc-framework className="font-mono" style={{ padding: "9px 16px", borderTop: "1px solid var(--k-line)", display: "flex", gap: 10, flexWrap: "wrap", alignItems: "baseline", fontSize: 11 }}>
                <span style={{ color: "var(--k-text)", flex: "1 1 260px", minWidth: 0 }}>{f.name}{f.date ? <span style={{ color: "var(--k-faint)" }}> · {f.date}</span> : null}</span>
                <span style={{ color: f.applicable > 0 ? "var(--k-amber)" : "var(--k-faint)" }}>applicable {f.applicable}</span>
                <span style={{ color: "var(--k-faint)" }}>n/a {f.notApplicable}</span>
                <span style={{ color: f.unknown > 0 ? "var(--k-sub)" : "var(--k-faint)" }}>unknown {f.unknown}</span>
              </div>
            ))}
          </div>
        )}
        <div className="px-4 py-2 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          Applicability is computed from each client's own recorded basis. A framework with no recorded basis reads unknown — not asserted (shown, never a countdown or a must-comply). A reprioritization overlay; it does not change the security posture score.
        </div>
      </Panel>

      {/* Q3a -- CRYPTO-AGILITY INDEX. The existing band PLUS grounded sub-signals (hardcoded call-sites, crypto
          abstraction) PLUS explicit honest-unavailable factors (central policy engine, HSM PQC) rendered
          DISTINCTLY as "not assessed / no signal", never a reassuring value. Honest-unavailable at 0 assets. */}
      <Panel icon={Gauge} title="Crypto-agility index" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>grounded signals + explicit honest-unavailable</span>}>
        {!agilityIx || agilityIx.state === "unavailable" ? (
          <div className="px-4 py-3 font-mono" data-agility-index-state="unavailable" style={{ fontSize: 11.5, color: "var(--k-faint)", lineHeight: 1.7 }}>
            No crypto inventory could be read for this scope, so the crypto-agility index is honest-unavailable (never a fabricated agility value). The factors below read “not assessed / no signal”, distinct from a real value.
          </div>
        ) : (
          <div data-agility data-scope={isEstate ? "estate" : "client"}>
            <div className="px-4 py-3 font-mono" style={{ fontSize: 11.5, color: "var(--k-sub)", lineHeight: 1.6 }}>
              Qualitative agility band: <span style={{ color: "var(--k-text)" }}>{agilityIx.band}</span> <span style={{ color: "var(--k-faint)" }}>({agilityIx.agility.rationale})</span>. {agilityIx.groundedCount} grounded factor{agilityIx.groundedCount === 1 ? "" : "s"}, {agilityIx.unavailableCount} honest-unavailable (no signal). No numeric score.
            </div>
            {agilityIx.factors.map((f) => {
              const grounded = f.state === "grounded";
              return (
                <div
                  key={f.key}
                  data-agility-factor
                  data-agility-factor-state={f.state}
                  className="font-mono"
                  style={{ padding: "8px 16px", borderTop: "1px solid var(--k-line)", borderLeft: grounded ? "2px solid var(--k-line)" : "2px dashed var(--k-line)", display: "flex", gap: 10, flexWrap: "wrap", alignItems: "baseline", fontSize: 11, opacity: grounded ? 1 : 0.8 }}
                >
                  <span style={{ color: grounded ? "var(--k-text)" : "var(--k-sub)", flex: "1 1 240px", minWidth: 0 }}>{f.label}</span>
                  {grounded ? (
                    <span style={{ color: "var(--k-text)" }}>{String(f.value)}</span>
                  ) : (
                    <span style={{ color: "var(--k-faint)", fontStyle: "italic" }}>not assessed / no signal</span>
                  )}
                  <span style={{ flexBasis: "100%", color: "var(--k-faint)", fontSize: 10 }}>{f.detail}</span>
                </div>
              );
            })}
          </div>
        )}
      </Panel>

      {/* Q3b + Q3c -- POST-QUANTUM READINESS. HONEST CONSTRAINT: the own attestation is NEVER rendered as
          PQ-ready / quantum-safe. It reads classical (Ed25519), PQ pending, blocked on a runtime primitive --
          neutral colours, no green, no PQ badge. Code-signing reads honest-unavailable with its citation. */}
      <Panel icon={KeyRound} title="Post-quantum readiness" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>readiness descriptors, not a PQ claim</span>}>
        {/* Q3b -- own-attestation PQ readiness. Classical-pending, never PQ-ready. */}
        <div data-pqc-readiness data-own-attestation className="px-4 py-3 font-mono" style={{ fontSize: 11.5, lineHeight: 1.7, borderBottom: "1px solid var(--k-line)" }}>
          {!attPq.available ? (
            <div style={{ color: "var(--k-faint)" }}>Own attestation: no attestation key issued yet (honest-unavailable). When issued it is classically signed (Ed25519); post-quantum signing is pending.</div>
          ) : (
            <>
              <div style={{ color: "var(--k-sub)" }}>
                Own attestation signing: <span style={{ color: "var(--k-text)" }}>{attPq.currentAlgorithm} (classical)</span> · <span style={{ color: "var(--k-sub)" }}>post-quantum: pending — not yet</span>
              </div>
              <div style={{ color: "var(--k-faint)", fontSize: 10.5 }}>{attPq.blockedOn}</div>
              <div style={{ color: "var(--k-faint)", fontSize: 10.5, marginTop: 4 }}>Target primitives (pending): {attPq.targets.join(", ")}. Swap points (readiness info, not performed):</div>
              {attPq.swapPoints.map((sp, i) => (
                <div key={i} style={{ color: "var(--k-faint)", fontSize: 10 }}>· {sp.location} — {sp.change}</div>
              ))}
            </>
          )}
        </div>
        {/* Q3c -- code / firmware signing readiness. Honest-unavailable + citation, never a fabricated pass. */}
        <div data-pqc-readiness data-code-signing className="px-4 py-3 font-mono" style={{ fontSize: 11.5, lineHeight: 1.7 }}>
          <div style={{ color: "var(--k-amber)" }}>Code / firmware signing: honest-unavailable</div>
          <div style={{ color: "var(--k-faint)", fontSize: 10.5 }}>{codeSign.reason}</div>
          {codeSign.provenanceObserved ? (
            <div style={{ color: "var(--k-faint)", fontSize: 10.5 }}>Build provenance observed (not the signing algorithm): {codeSign.provenanceObserved.verified} verified · {codeSign.provenanceObserved.weak} weak · {codeSign.provenanceObserved.missing} missing.</div>
          ) : null}
          <div style={{ color: "var(--k-faint)", fontSize: 10.5, marginTop: 4 }}>Recommendation ({codeSign.citation.source}): {codeSign.citation.recommended} — {codeSign.citation.label}.</div>
        </div>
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
