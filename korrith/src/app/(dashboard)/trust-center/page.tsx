import { Handshake, ShieldCheck, FileCheck2, BadgeCheck, ScrollText, Link2, Bot } from "lucide-react";

import { requireOperator } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import { buildTrustCenter, lensFraming, primaryLensForScope, type LensFraming } from "@/lib/agents/trust-center";
import type { AgentSafetyPosture } from "@/lib/agents/agent-safety-posture";
import { supplyChainAssuranceForScope, LINK_STATE_ORDER, type LinkState } from "@/lib/agents/supply-chain-assurance";
import { Panel } from "@/components/instrument/instrument";
import { IssueAttestationButton, BundleShare, AddSupplyChainLinkForm } from "./client";

// The five ladder rungs rendered with DISTINCT tones. invalid (red) and unattested-unavailable (faint/gray)
// are NEVER a reassuring green; verified-expired/verified-stale read amber (verified BUT stale, visibly not
// fresh); verified-fresh is the ONLY green. The LABEL text is the rung string itself (from LINK_STATE_ORDER),
// so it can never drift from the Stage-1 ladder.
const RUNG_TONE: Record<LinkState, string> = {
  invalid: "var(--k-red)",
  "unattested-unavailable": "var(--k-faint)",
  "verified-expired": "var(--k-amber)",
  "verified-stale": "var(--k-amber)",
  "verified-fresh": "var(--k-green)",
};
const rungTone = (s: LinkState | null): string => (s ? RUNG_TONE[s] : "var(--k-faint)");

/*
 * Trust Center (Phase 5) -- the channel / relying-party surface, holder-controlled. It packages the scope's
 * validated posture into a self-contained, independently-verifiable bundle a relying party (an underwriter or
 * a third-party-risk team) can check on its own cryptographic merits with NO Korrith account. The crypto checks
 * are made VISIBLE (content-hash recomputes / chain link holds / signature verifies under the pinned key), so
 * the holder sees the verdict is crypto-derived, not asserted. Honest states throughout; an assessment, framed
 * for a relying party; the posture score is the Layer-1 measure surfaced as-is (no new rating). Moves no score.
 */
export const dynamic = "force-dynamic";

// One crypto check rendered as a visible fact (reused from the 4.4 proof-replay integrity rendering): green ✓ /
// red ✗ / faint — (unavailable). The verdict is DERIVED from these, not asserted.
function IntegrityFlag({ ok, label }: { ok: boolean | null; label: string }) {
  const tone = ok === true ? "var(--k-green)" : ok === false ? "var(--k-red)" : "var(--k-faint)";
  const mark = ok === true ? "✓" : ok === false ? "✗" : "—";
  return <span data-integrity-flag style={{ color: tone }}>{mark} {label}</span>;
}

// The three-way honest state, rendered DISTINCTLY: addressed-with-evidence (green), partial (amber),
// not-addressed (red). The label text carries the honest meaning; a gap is shown, never buried.
const ASI_STATE_TONE: Record<string, string> = { addressed: "var(--k-green)", partial: "var(--k-amber)", "not-addressed": "var(--k-red)" };
const ASI_STATE_LABEL: Record<string, string> = { addressed: "addressed — with evidence", partial: "partial", "not-addressed": "not addressed" };

// One OWASP Agentic control row. An addressed/partial item ALWAYS renders its linked evidence (the file /
// symbol / covering test) so the claim is checkable, never a bare checkmark; a partial item also shows its
// gap; a not-addressed item shows its honest reason. All ten render, gaps included.
function AsiRow({ c }: { c: AgentSafetyPosture["controls"][number] }) {
  const tone = ASI_STATE_TONE[c.state] ?? "var(--k-faint)";
  return (
    <div data-asi data-asi-id={c.id} data-asi-state={c.state} className="font-mono" style={{ padding: "10px 16px", borderTop: "1px solid var(--k-line)", display: "flex", flexDirection: "column", gap: 5 }}>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "baseline" }}>
        <span style={{ color: "var(--k-faint)", fontSize: 10.5, minWidth: 44 }}>{c.id}</span>
        <span style={{ color: "var(--k-text)", fontSize: 12, flex: "1 1 240px", minWidth: 0 }}>{c.title}</span>
        <span data-asi-state-label style={{ color: tone, fontSize: 10.5 }}>{ASI_STATE_LABEL[c.state] ?? c.state}</span>
      </div>
      <div style={{ color: "var(--k-faint)", fontSize: 10, lineHeight: 1.5 }}>{c.risk}</div>
      {c.state === "not-addressed" ? (
        <div data-asi-reason style={{ color: "var(--k-sub)", fontSize: 10.5, lineHeight: 1.6 }}>{c.reason}</div>
      ) : (
        <>
          <div style={{ color: "var(--k-sub)", fontSize: 10.5, lineHeight: 1.6 }}>{c.rationale}</div>
          {c.state === "partial" ? <div data-asi-gap style={{ color: "var(--k-amber)", fontSize: 10, lineHeight: 1.6 }}>Gap: {c.gap}</div> : null}
          <div style={{ display: "flex", flexDirection: "column", gap: 3, marginTop: 2 }}>
            {c.evidence.map((e, i) => (
              <div key={i} data-asi-evidence className="font-mono" style={{ fontSize: 9.5, color: "var(--k-faint)", lineHeight: 1.5, paddingLeft: 10, borderLeft: "2px solid var(--k-line)" }}>
                <span style={{ color: "var(--k-cyan)" }}>{e.artifact}</span>{e.symbol ? <span> · {e.symbol}</span> : null}{e.test ? <span> · test: <span style={{ color: "var(--k-sub)" }}>{e.test}</span></span> : null}
                <div style={{ color: "var(--k-faint)" }}>{e.demonstrates}</div>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

function LensCard({ f }: { f: LensFraming }) {
  return (
    <div className="font-mono" style={{ flex: "1 1 320px", minWidth: 0, border: "1px solid var(--k-line)", borderRadius: 6, padding: "12px 14px" }}>
      <div style={{ fontSize: 12.5, color: "var(--k-text)", marginBottom: 6 }}>{f.headline}</div>
      <div style={{ fontSize: 11, color: "var(--k-sub)", lineHeight: 1.6, marginBottom: 8 }}>{f.subcopy}</div>
      <ul style={{ margin: 0, paddingLeft: 16, display: "flex", flexDirection: "column", gap: 4 }}>
        {f.bullets.map((b, i) => <li key={i} style={{ fontSize: 10.5, color: "var(--k-faint)", lineHeight: 1.5 }}>{b}</li>)}
      </ul>
    </div>
  );
}

export default async function TrustCenterPage() {
  const t = await requireOperator();
  const scope = await getActiveScope(t);
  const lens = primaryLensForScope(scope);
  const view = await buildTrustCenter(t.orgId, t.orgName, scope, lens);
  const other = lensFraming(lens === "underwriter" ? "tprm" : "underwriter", scope.kind);
  const p = view.posture;
  const bundleJson = view.bundle ? JSON.stringify(view.bundle, null, 2) : null;

  // Phase 5.3 -- supply-chain assurance, derive-on-read: every render re-verifies each link OFFLINE (no cached
  // verdict). Client = this chain's links; estate = counts-only. The managed-client list feeds the add-link form.
  const chain = await supplyChainAssuranceForScope(t.orgId, scope);
  const clients = await prisma.client.findMany({ where: { orgId: t.orgId, status: "active" }, orderBy: { name: "asc" }, select: { id: true, name: true } });

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-trust-center data-scope={view.scopeKind}>
      <Panel icon={Handshake} title={`Trust Center · ${view.scopeLabel}`} right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>verify, don&rsquo;t trust</span>}>
        <div className="px-4 py-3 font-mono" style={{ fontSize: 11.5, color: "var(--k-sub)", lineHeight: 1.7 }}>
          Package this scope&rsquo;s validated posture into a self-contained bundle a relying party can re-verify on its own cryptographic merits, with no Korrith account. The same verifiable evidence serves two audiences:
        </div>
        <div className="px-4 py-3" style={{ display: "flex", flexWrap: "wrap", gap: 12 }}>
          <LensCard f={view.framing} />
          <LensCard f={other} />
        </div>
      </Panel>

      {/* Honest posture summary (proven / detected / unavailable), the Layer-1 score surfaced AS-IS. */}
      <Panel icon={ShieldCheck} title="Posture" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>Layer-1 score, surfaced as-is</span>}>
        <div className="px-4 py-3 font-mono" style={{ fontSize: 11.5, color: "var(--k-sub)", display: "flex", flexWrap: "wrap", gap: 20 }}>
          <span>score <span style={{ color: "var(--k-text)", fontSize: 15 }}>{p.score == null ? "n/a" : `${p.score}`}</span>{p.grade ? ` · ${p.grade}` : ""}{p.band ? ` · ${p.band}` : ""}</span>
          <span data-tc-proven><span style={{ color: "var(--k-red)", fontSize: 15 }}>{p.provenExposures}</span> proven-exploitable</span>
          <span data-tc-detected><span style={{ color: "var(--k-amber)", fontSize: 15 }}>{p.detectedUnvalidated}</span> detected-unvalidated</span>
          <span data-tc-closed><span style={{ color: "var(--k-green)", fontSize: 15 }}>{p.provenClosed}</span> proven-closed</span>
          <span data-tc-absent><span style={{ color: "var(--k-green)", fontSize: 15 }}>{p.testedAbsent}</span> tested-absent</span>
        </div>
        <div className="px-4 py-2 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          Proven and detected-but-unvalidated are kept separate; clean only where a scan proved it. The score is the transparent Layer-1 measure, surfaced as-is; the versioned reliance language below governs what may be relied upon.
        </div>
        <div className="px-4 py-2" style={{ borderTop: "1px solid var(--k-line)", display: "flex", flexWrap: "wrap", gap: 14 }}>
          {p.compliance.map((c) => (
            <span key={c.framework} className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)" }}>{c.framework}: <span style={{ color: c.evidencedControls ? "var(--k-sub)" : "var(--k-faint)" }}>{c.evidencedControls}/{c.totalControls}</span>{c.gapControls ? ` (${c.gapControls} gap)` : ""}</span>
          ))}
        </div>
      </Panel>

      {/* INDEPENDENT VERIFICATION -- the crypto made visible. The verdict is DERIVED from these checks. */}
      <Panel icon={BadgeCheck} title="Independent verification" right={view.verify ? <span data-tc-allgenuine className="font-mono" style={{ fontSize: 11, color: view.verify.allGenuine ? "var(--k-green)" : "var(--k-amber)" }}>{view.verify.allGenuine ? "all genuine" : "see below"}</span> : null}>
        <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.7 }}>
          These checks run on the bundle&rsquo;s own cryptography (Ed25519 + hash chain) under the pinned signing key. A relying party can reproduce them with no Korrith account.
        </div>
        {!view.attestationPresent || !view.verify ? (
          <div className="px-4 py-4 font-mono" data-tc-empty style={{ fontSize: 12, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>No attestation issued for this scope yet, so there is nothing to verify. Honest-empty rather than an unverifiable claim. Issue one below.</div>
        ) : (
          <>
            <div className="px-4 py-3 font-mono" style={{ fontSize: 11, borderTop: "1px solid var(--k-line)", display: "flex", flexWrap: "wrap", gap: 12 }}>
              <span data-tc-att-status style={{ color: view.verify.attestation.genuine ? "var(--k-green)" : "var(--k-red)" }}>attestation: {view.verify.attestation.status}</span>
              <IntegrityFlag ok={view.verify.keyPinned} label="signed by the pinned key" />
              <IntegrityFlag ok={view.verify.relianceHashOk} label="reliance language intact" />
              <span style={{ color: "var(--k-faint)" }}>key {view.bundle!.publicKeyId.slice(0, 16)}</span>
            </div>
            {view.verify.proofs.length === 0 ? (
              <div className="px-4 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>No replayable proof in the bundle yet (honest-empty).</div>
            ) : view.verify.proofs.map((pr) => (
              <div key={pr.index} data-tc-proof data-verdict={pr.verdict} className="font-mono" style={{ display: "flex", flexWrap: "wrap", gap: 12, padding: "8px 16px", borderTop: "1px solid var(--k-line)", fontSize: 10 }}>
                <span style={{ color: pr.verdict === "valid" ? "var(--k-green)" : pr.verdict === "invalid" ? "var(--k-red)" : "var(--k-amber)", minWidth: 70 }}>proof {pr.index + 1}: {pr.verdict}</span>
                <IntegrityFlag ok={pr.contentHashOk} label="content hash" />
                <IntegrityFlag ok={pr.chainLinkOk} label="chain link" />
                <IntegrityFlag ok={pr.signatureOk} label="signature" />
                <IntegrityFlag ok={pr.keyPinOk} label="pinned key" />
              </div>
            ))}
          </>
        )}
      </Panel>

      {/* X1a -- Agent-safety posture: Korrith's OWN reasoning agent (Argus) mapped to the OWASP Agentic Top 10.
          A checkable self-attestation -- each addressed/partial item links to real code + a covering test the
          reader can open. All ten render, gaps (partial / not-addressed) shown as plainly as the wins. */}
      <Panel icon={Bot} title="Agent-safety posture · OWASP Agentic Top 10" right={<span data-asi-summary className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{view.agentSafety.summary.addressed} addressed · {view.agentSafety.summary.partial} partial · {view.agentSafety.summary.notAddressed} not addressed</span>}>
        <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-sub)", lineHeight: 1.7 }} data-asi-subject>
          How Korrith&rsquo;s own reasoning agent (Argus) and its Layer-3 governor are safety-governed, mapped to the OWASP Agentic Top 10. Each addressed or partial item links to the real code and, where one exists, the covering test — so you can open and check it yourself. This is our own posture, not an assessment of your AI agents; a checkable posture statement bounded to that evidence.
        </div>
        <div className="px-4 pb-1 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", lineHeight: 1.6 }}>
          The gaps are shown in full: a partial item states what is missing, and a not-addressed item states the honest reason — an item with no real evidence can never render as addressed.
        </div>
        {view.agentSafety.controls.map((c) => <AsiRow key={c.id} c={c} />)}
      </Panel>

      {/* Phase 5.3 -- Supply-chain assurance: each link independently verifiable + honestly fresh; the chain's
          freshness is the weakest link. Client = this chain's links; estate = counts-only. Derive-on-read. */}
      <Panel icon={Link2} title="Supply-chain assurance" right={<span data-sca-chain className="font-mono" style={{ fontSize: 11, color: rungTone(chain.chainState) }}>{chain.empty ? "no links" : `chain: ${chain.chainState}`}</span>}>
        <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.7 }}>
          Each link&rsquo;s posture is re-verified here on its own cryptography (no Korrith account). The chain&rsquo;s freshness is the weakest link: one unverified, unattested, expired, or stale link governs the whole chain. An unattested link reads unavailable, never a reassuring clean.
        </div>
        {chain.empty ? (
          <div className="px-4 py-4 font-mono" data-sca-empty style={{ fontSize: 12, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>No supply-chain links recorded for this scope yet. Add one below. Honest-empty rather than a fabricated all-clear.</div>
        ) : chain.scope === "client" ? (
          chain.links.map((l) => (
            <div key={l.id} data-sca-link data-state={l.state} className="font-mono" style={{ display: "flex", flexWrap: "wrap", gap: 10, padding: "9px 16px", borderTop: "1px solid var(--k-line)", fontSize: 11 }}>
              <span style={{ color: "var(--k-text)", flex: "1 1 220px", minWidth: 0 }}>{l.label}</span>
              <span style={{ color: "var(--k-faint)", fontSize: 10 }}>{l.kind}</span>
              <span data-sca-state style={{ color: RUNG_TONE[l.state], minWidth: 150 }}>{l.state}</span>
              <span style={{ color: "var(--k-faint)", fontSize: 10, flex: "2 1 260px" }}>{l.reason}{l.expiresAt ? ` · expires ${l.expiresAt.slice(0, 10)}` : ""}</span>
            </div>
          ))
        ) : (
          <div className="px-4 py-3" style={{ borderTop: "1px solid var(--k-line)", display: "flex", flexWrap: "wrap", gap: 16 }}>
            <span data-sca-count className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}><span style={{ color: "var(--k-text)", fontSize: 15 }}>{chain.linkCount}</span> links</span>
            {LINK_STATE_ORDER.map((rung) => (
              <span key={rung} data-sca-rung={rung} className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}><span style={{ color: RUNG_TONE[rung], fontSize: 15 }}>{chain.byState[rung]}</span> {rung}</span>
            ))}
          </div>
        )}
        <div className="px-4 py-2" style={{ borderTop: "1px solid var(--k-line)" }}>
          <AddSupplyChainLinkForm clients={clients} />
        </div>
      </Panel>

      {/* Shareable bundle + issue/refresh. */}
      <Panel icon={FileCheck2} title="Shareable bundle">
        <IssueAttestationButton />
        {bundleJson ? <BundleShare bundleJson={bundleJson} /> : <div className="px-4 py-4 font-mono" style={{ fontSize: 12, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>Issue an attestation to assemble a shareable, independently-verifiable bundle.</div>}
      </Panel>

      {/* The versioned reliance language (the legal block that governs reliance). */}
      <Panel icon={ScrollText} title="Reliance language" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{view.reliance.version}</span>}>
        <pre className="font-mono" data-tc-reliance style={{ fontSize: 10.5, color: "var(--k-sub)", lineHeight: 1.7, padding: "12px 16px", margin: 0, whiteSpace: "pre-wrap" }}>{view.reliance.text}</pre>
        <div className="px-4 py-2 font-mono" style={{ fontSize: 9.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>version {view.reliance.version} · content hash {view.reliance.hash.slice(0, 16)} — this exact wording travels with every bundle and is hash-verified.</div>
      </Panel>
    </div>
  );
}
