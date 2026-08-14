import { ShieldCheck, ClipboardCheck, ListChecks, Workflow, FileLock2, AlertTriangle, FileSearch, Layers, Gauge } from "lucide-react";

import { requireOperator } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { buildAssurance, threatDebtForScope, type ClosedLoopState, type ThreatDebtDimension } from "@/lib/agents/validated-exposure-assurance";
import { remediationVerificationForScope } from "@/lib/agents/remediation-verification";
import { RemediationVerificationPanel } from "@/components/cyber/remediation-verification-panel";
import { ctemStageMap } from "@/lib/agents/ctem";
import { proofReplaysForScope, replayProof, type ReplayVerdict } from "@/lib/agents/proof-replay";
import { auditEvidenceForScope } from "@/lib/agents/audit-evidence";
import { AuditEvidencePanel } from "@/components/cyber/audit-evidence-panel";
import { Panel, toneColor } from "@/components/instrument/instrument";
import { severityColor } from "@/lib/insights";
import { relativeTime } from "@/lib/utils";
import { NavLink } from "@/components/loader/nav-link";

/*
 * Validated-exposure assurance: the audit-grade closer. It READS the Phase 2 to 5b validations and
 * consolidates them: the validated-exposure ledger, the closed find/validate/remediate/re-validate/
 * prove loop, the remediation prioritized by validated risk, the compliance-grade evidence mapping,
 * and a tamper-evident evidence chain. It runs NO active test. Honest states only: proven-exploitable
 * only when a validation confirmed it, proven-closed only with a stored re-validation proof. On BOTH
 * profiles; a client sees only its own validated exposures.
 */
export const dynamic = "force-dynamic";

const CL_LABEL: Record<ClosedLoopState, string> = { proven_exploitable: "proven exploitable", remediated: "remediated", proven_closed: "proven closed", re_open: "re-open" };
const CL_TONE: Record<ClosedLoopState, string> = { proven_exploitable: "var(--k-red)", remediated: "var(--k-amber)", proven_closed: "var(--k-green)", re_open: "var(--k-red)" };

function stamp(d: Date | null): string {
  return d ? `${relativeTime(d)} (${d.toISOString().slice(0, 10)})` : "n/a";
}

const VERDICT_LABEL: Record<ReplayVerdict, string> = { valid: "VALID", invalid: "INVALID", "unable-to-verify": "undetermined" };
const VERDICT_TONE: Record<ReplayVerdict, string> = { valid: "var(--k-green)", invalid: "var(--k-red)", "unable-to-verify": "var(--k-amber)" };

// One integrity check rendered as a visible crypto fact, so a viewer sees the verdict is DERIVED from
// these checks (not asserted). null = the source proof is archived, honestly shown as unavailable ("—").
function IntegrityFlag({ ok, label }: { ok: boolean | null; label: string }) {
  const tone = ok === true ? "var(--k-green)" : ok === false ? "var(--k-red)" : "var(--k-faint)";
  const mark = ok === true ? "✓" : ok === false ? "✗" : "—";
  return <span data-integrity-flag style={{ color: tone }}>{mark} {label}</span>;
}

// A threat-debt dimension rendered with the THREE-WAY distinction (load-bearing): an AVAILABLE dimension shows a
// real count (0 = "none", a genuine honest-empty); an UNAVAILABLE dimension renders DISTINCTLY as "not tracked
// yet" with its reason -- never a 0, never a flat/reassuring value. 0 and unavailable are different claims.
function DebtDimension({ label, dim }: { label: string; dim: ThreatDebtDimension }) {
  if (dim.state === "available") {
    return (
      <div data-debt-dim={label} data-dim-state="available" className="font-mono" style={{ flex: "1 1 200px", border: "1px solid var(--k-line)", borderRadius: 6, padding: "10px 12px" }}>
        <div style={{ fontSize: 18, color: dim.count > 0 ? "var(--k-amber)" : "var(--k-faint)" }}>{dim.count}</div>
        <div style={{ fontSize: 10.5, color: "var(--k-sub)" }}>{label}</div>
      </div>
    );
  }
  return (
    <div data-debt-dim={label} data-dim-state="unavailable" className="font-mono" title={dim.reason} style={{ flex: "1 1 200px", border: "1px solid var(--k-line)", borderLeft: "3px dashed var(--k-amber)", borderRadius: 6, padding: "10px 12px", fontStyle: "italic" }}>
      <div style={{ fontSize: 11, color: "var(--k-amber)" }}>not tracked yet</div>
      <div style={{ fontSize: 10.5, color: "var(--k-sub)" }}>{label}</div>
      <div style={{ fontSize: 9, color: "var(--k-faint)", marginTop: 3 }}>{dim.reason}</div>
    </div>
  );
}

export default async function AssurancePage() {
  const t = await requireOperator();
  const scope = await getActiveScope(t);
  // Anchor the evidence chain on load (append:true). Idempotent: it records only genuinely new
  // validation/closure events and changes nothing in Phases 2 to 5b.
  const a = await buildAssurance(t.orgId, scope, { append: true });
  // Remediation verification (Stage 2 surface): the four honest states per remediated finding, read-only
  // over the Stage-1 reader. Estate renders counts only; a client renders its own per-finding states.
  const rv = await remediationVerificationForScope(t.orgId, scope);
  const isClient = scope.kind === "client";

  // C1 -- CTEM stage map + point-in-time threat-debt board (read-only, no score). The CTEM strip names the five
  // stages over existing capabilities (an unbacked stage reads honest-unavailable, never a green checkmark); the
  // threat-debt board is validated findings only, with the three-way honest distinction (count / not-tracked /
  // honest-empty). Estate = counts only (matched to the closed-loop board); client = its own.
  const ctem = await ctemStageMap(t.orgId, scope);
  const tdb = await threatDebtForScope(t.orgId, scope);

  // Phase 4.4 -- replay the most recent proofs from the tamper-evident chain and re-verify each. Read-only;
  // the verdict is derived from each proof's own hash chain + Ed25519 signature. Boundary-safe (per-scope).
  const replayList = await proofReplaysForScope(t.orgId, scope);
  const replays = await Promise.all(
    replayList.proofs.slice(-8).reverse().map(async (p) => {
      const r = await replayProof(t.orgId, scope, p.seq);
      return {
        seq: p.seq,
        what: r.record ? `${r.record.entryType}${r.record.proofTitle ? ` · ${r.record.proofTitle}` : ` · ${r.record.backingRef}`}` : `seq ${p.seq}`,
        who: r.record?.collectedBy ?? p.collectedBy,
        when: (r.record?.collectedAt ?? p.collectedAt).slice(0, 10),
        verdict: r.verdict,
        contentHashOk: r.contentHashOk,
        chainLinkOk: r.chainLinkOk,
        chainIntact: r.chainIntact,
        signatureOk: r.signatureOk,
        contentHash: (r.record?.contentHash ?? "").slice(0, 16),
        publicKeyId: (r.artifact?.publicKeyId ?? "").slice(0, 16),
        algorithm: r.artifact?.algorithm ?? "ed25519",
        reason: r.reason,
      };
    })
  );

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-assurance-page data-scope={a.scope}>
      <Panel icon={ShieldCheck} title={`Validated-exposure assurance${isClient ? ` · ${a.scopeLabel}` : ""}`}>
        <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.6 }}>
          Audit-grade evidence consolidated from the gated, authorized validations. Every exposure here was actively CONFIRMED, kept separate from merely-detected. Proven-closed is asserted only where a later sweep observed it absent with stored proof. This surface runs no active test; it reads and records the assurance evidence chain.
        </div>
      </Panel>

      {/* C1 -- CTEM pipeline: the five stages named over the EXISTING capability that implements each. A stage
          with real backing reads "active" (green); a stage with no backing yet reads honest-unavailable (amber,
          dashed) -- NEVER a completed/green checkmark, so the strip can never fabricate a maturity claim. */}
      <Panel icon={Layers} title="CTEM pipeline" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{ctem.stages.filter((s) => s.state === "active").length}/5 stages backed</span>}>
        <div className="px-4 py-3" data-ctem style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
          {ctem.stages.map((s) => {
            const active = s.state === "active";
            return (
              <div key={s.id} data-ctem-stage={s.id} data-ctem-state={s.state} className="font-mono" style={{ flex: "1 1 175px", border: "1px solid var(--k-line)", borderLeft: `3px ${active ? "solid var(--k-green)" : "dashed var(--k-amber)"}`, borderRadius: 6, padding: "10px 12px" }}>
                <div style={{ fontSize: 12.5, color: "var(--k-text)" }}>{s.name}</div>
                <div style={{ fontSize: 9, color: "var(--k-faint)", lineHeight: 1.4, marginTop: 2 }}>{s.capability}</div>
                <div style={{ fontSize: 10.5, color: active ? "var(--k-sub)" : "var(--k-amber)", marginTop: 5, fontStyle: active ? "normal" : "italic" }}>{active ? s.detail : `not wired yet — ${s.detail}`}</div>
              </div>
            );
          })}
        </div>
        <div className="px-4 py-2 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          Continuous exposure management (CTEM), named over the capabilities that implement each stage. Not a checklist: a stage with no backing yet reads honest-unavailable, never a completed checkmark. Moves no posture score.
        </div>
      </Panel>

      {/* Tamper-evident evidence chain indicator. */}
      <Panel icon={FileLock2} title="Tamper-evident evidence record" right={<span data-assurance-chain={a.chain.intact ? "intact" : "broken"} className="font-mono" style={{ fontSize: 11, color: a.chain.intact ? "var(--k-green)" : "var(--k-red)" }}>{a.chain.eventCount === 0 ? "no events yet" : a.chain.intact ? "chain intact" : `BROKEN at event ${a.chain.brokenAtSeq}`}</span>}>
        <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-sub)", lineHeight: 1.7 }}>
          <div>{a.chain.eventCount} hash-chained event{a.chain.eventCount === 1 ? "" : "s"} for this scope. Any later alteration of a stored proof breaks the chain and is detectable here.</div>
          {a.chain.head ? <div style={{ color: "var(--k-faint)" }}>chain head: <span className="font-mono" style={{ color: "var(--k-cyan)" }}>{a.chain.head.slice(0, 32)}</span></div> : <div style={{ color: "var(--k-faint)" }}>No evidence recorded yet for this scope.</div>}
          {!a.chain.intact ? <div style={{ color: "var(--k-red)" }}><AlertTriangle size={12} /> The evidence chain is broken at event {a.chain.brokenAtSeq}: a stored proof was altered after recording.</div> : null}
        </div>
      </Panel>

      {/* Phase 4.4 -- Proof replay: re-verify a past proof from the tamper-evident chain, independently. The
          verdict is DERIVED from the proof's own cryptography (hash chain + Ed25519 signature), not asserted. */}
      <Panel icon={FileSearch} title="Proof replay — independent re-verification" right={<span data-proof-replay-count className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{replayList.proofs.length === 0 ? "no replayable proofs" : `${replayList.proofs.length} replayable`}</span>}>
        <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.7, borderBottom: replays.length ? "1px solid var(--k-line)" : "none" }}>
          Replay a past validation exactly as recorded and re-verify it. The verdict is <span style={{ color: "var(--k-sub)" }}>derived from the proof&rsquo;s own cryptography</span> — the content hash recomputes, the hash-chain link holds, and the Ed25519 signature verifies against the pinned public key — not from Korrith&rsquo;s assertion. Each proof carries a self-contained artifact a third party can re-verify offline (verifyProofReplay), with no Korrith account. Pure verification: it re-checks stored evidence and runs no live action.
        </div>
        {replays.length === 0 ? (
          <div className="px-4 py-5 font-mono" data-proof-replay-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>No replayable proofs for this scope yet. Honestly empty rather than a fabricated valid.</div>
        ) : (
          replays.map((r) => (
            <div key={r.seq} data-proof-replay-row data-replay-verdict={r.verdict} className="font-mono" style={{ display: "flex", flexWrap: "wrap", gap: 10, padding: "10px 16px", borderTop: "1px solid var(--k-line)" }}>
              <div style={{ flex: "1 1 340px", minWidth: 0 }}>
                <div style={{ fontSize: 12, color: "var(--k-text)" }}>{r.what}</div>
                <div style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3 }}>who: {r.who} · when: {r.when}</div>
                <div style={{ fontSize: 10, marginTop: 5, display: "flex", flexWrap: "wrap", gap: 12, lineHeight: 1.5 }}>
                  <IntegrityFlag ok={r.contentHashOk} label="content hash recomputes" />
                  <IntegrityFlag ok={r.chainLinkOk} label="chain link holds" />
                  <IntegrityFlag ok={r.chainIntact} label="chain intact to here" />
                  <IntegrityFlag ok={r.signatureOk} label="Ed25519 signature verifies" />
                </div>
                <div style={{ fontSize: 9.5, color: "var(--k-faint)", marginTop: 4 }}>{r.reason}</div>
                <div style={{ fontSize: 9, color: "var(--k-faint)", marginTop: 3 }}>self-contained artifact: {r.algorithm} · content <span style={{ color: "var(--k-cyan)" }}>{r.contentHash}</span> · signed by key <span style={{ color: "var(--k-cyan)" }}>{r.publicKeyId}</span> — recompute the hashes and verify the signature offline; no Korrith account needed.</div>
              </div>
              <span data-replay-badge style={{ fontSize: 11, color: VERDICT_TONE[r.verdict], alignSelf: "flex-start" }}>{VERDICT_LABEL[r.verdict]}</span>
            </div>
          ))
        )}
      </Panel>

      {/* 1) Validated-exposure ledger. */}
      <Panel icon={ClipboardCheck} title="Validated-exposure ledger" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{a.ledger.length} proven · {a.detectedUnvalidatedCount} detected-unvalidated</span>}>
        <div className="px-4 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          Every exposure an active, gated validation actually CONFIRMED. Detected-but-unvalidated findings are counted separately ({a.detectedUnvalidatedCount}) and never shown as proven.
        </div>
        {a.ledger.length === 0 ? (
          <div className="px-4 py-5 font-mono" data-assurance-ledger-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>Nothing has been actively validated for this scope yet. The ledger is honestly empty rather than asserting unproven exploitability.</div>
        ) : (
          a.ledger.map((l) => (
            <div key={l.findingId} data-assurance-ledger-row className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "flex-start", gap: 10, padding: "10px 16px", borderTop: "1px solid var(--k-line)" }}>
              <div style={{ flex: "1 1 340px", minWidth: 0 }}>
                <NavLink href={`/cybersecurity/finding/${l.findingId}`} style={{ fontSize: 12.5, color: "var(--k-text)" }}>{l.title}</NavLink>
                <div style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3 }}>proven: {l.proven}{l.actors.length ? ` · actors: ${l.actors.join(", ")}` : ""}</div>
                <div style={{ fontSize: 10, color: "var(--k-faint)" }}>{l.phaseLabel} · validated {stamp(l.validatedAt)} · {l.authorizationRef}</div>
              </div>
              <span style={{ fontSize: 10, color: toneColor(severityColor(l.severity)) }}>{l.severity}</span>
              <span style={{ fontSize: 10, color: CL_TONE[l.state] }}>{CL_LABEL[l.state]}</span>
            </div>
          ))
        )}
      </Panel>

      {/* 2) Closed-loop status board. */}
      <Panel icon={Workflow} title="Closed-loop status (find, validate, remediate, re-validate, prove)">
        <div className="px-4 py-3" style={{ display: "flex", flexWrap: "wrap", gap: 14, borderBottom: a.closedLoop.length ? "1px solid var(--k-line)" : "none" }}>
          {(Object.keys(CL_LABEL) as ClosedLoopState[]).map((s) => (
            <div key={s} className="font-mono" data-assurance-cl={s} style={{ fontSize: 11, color: "var(--k-faint)" }}>
              <span style={{ color: CL_TONE[s], fontSize: 18 }}>{a.closedLoopSummary[s]}</span> {CL_LABEL[s]}
            </div>
          ))}
        </div>
        {a.closedLoop.filter((c) => c.state === "proven_closed" || c.state === "re_open").map((c) => (
          <div key={c.findingId} className="font-mono" style={{ display: "flex", flexWrap: "wrap", gap: 10, padding: "8px 16px", borderTop: "1px solid var(--k-line)", fontSize: 10.5 }}>
            <span style={{ color: CL_TONE[c.state], minWidth: 110 }}>{CL_LABEL[c.state]}</span>
            <span style={{ color: "var(--k-text)", flex: "1 1 220px" }}>{c.title}</span>
            <span style={{ color: "var(--k-faint)" }}>{c.proof ?? ""}{c.timeToClosureDays != null ? ` · ${c.timeToClosureDays}d to closure` : ""}</span>
          </div>
        ))}
      </Panel>

      {/* 2b) Remediation verification: did the fix actually work? The four honest states, re-validation-failed
          the most prominent. A client sees its own per-finding states + the path to the signed proof; the
          estate sees portfolio counts only (no single client's finding). */}
      <RemediationVerificationPanel model={rv} boundary={scope.kind} />

      {/* C1 -- Threat-debt board (point-in-time, VALIDATED findings only). Anti-vanity: no "debt reduced by X%"
          headline -- the over-time data is honest-unavailable, so that claim has no basis and never appears. A
          sparse board is the CORRECT state ("this is what we can prove; the rest is not tracked yet"). */}
      <Panel icon={Gauge} title="Threat-debt board" right={<span data-threat-debt-head className="font-mono" style={{ fontSize: 11, color: tdb.empty ? "var(--k-faint)" : "var(--k-amber)" }}>{tdb.empty ? "nothing validated yet" : `${tdb.outstanding} outstanding (validated)`}</span>}>
        <div className="px-4 py-3 font-mono" data-threat-debt data-scope={tdb.scope} style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          Threat debt is <span style={{ color: "var(--k-text)" }}>validated findings only</span> (proven-exploitable = current debt; proven-closed = validated-resolved). Point-in-time — the created/broken trend over time is not tracked yet, so no &ldquo;debt reduced by X%&rdquo; is shown (that would have no basis). A separate honest lens; it moves no posture score.
        </div>
        {tdb.empty ? (
          <div className="px-4 py-5 font-mono" data-threat-debt-empty style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
            No findings have been validated for this scope yet, so there is no validated threat debt to show. This is the honest state — what we can prove, and no more — <span style={{ color: "var(--k-sub)" }}>not an all-clear</span>. {tdb.detectedUnvalidated} finding{tdb.detectedUnvalidated === 1 ? " is" : "s are"} detected-but-unvalidated (counted separately below, never as threat debt).
          </div>
        ) : (
          <div className="px-4 py-3" style={{ display: "flex", flexWrap: "wrap", gap: 14, borderBottom: "1px solid var(--k-line)" }}>
            <div className="font-mono" data-debt-count="outstanding" style={{ fontSize: 11, color: "var(--k-faint)" }}><span style={{ color: "var(--k-red)", fontSize: 18 }}>{tdb.outstanding}</span> outstanding (proven-exploitable)</div>
            <div className="font-mono" data-debt-count="proven-closed" style={{ fontSize: 11, color: "var(--k-faint)" }}><span style={{ color: "var(--k-green)", fontSize: 18 }}>{tdb.provenClosed}</span> proven-closed</div>
            <div className="font-mono" data-debt-count="remediated-unproven" style={{ fontSize: 11, color: "var(--k-faint)" }}><span style={{ color: "var(--k-amber)", fontSize: 18 }}>{tdb.remediatedUnproven}</span> remediated (not re-proven)</div>
            <div className="font-mono" data-debt-count="reopened" style={{ fontSize: 11, color: "var(--k-faint)" }}><span style={{ color: "var(--k-red)", fontSize: 18 }}>{tdb.reopened}</span> re-opened</div>
          </div>
        )}
        {/* detected-but-unvalidated: carried SEPARATELY, explicitly NOT threat debt (detected != validated). */}
        <div className="px-4 py-2 font-mono" data-detected-not-debt style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)" }}>
          <span style={{ color: "var(--k-sub)" }}>{tdb.detectedUnvalidated}</span> detected-but-unvalidated — <span style={{ color: "var(--k-text)" }}>NOT counted as threat debt</span> (detected ≠ validated).
        </div>
        {/* The three-way dimensions: an available count (accepted) vs honest-unavailable (compensated, over-time). */}
        <div className="px-4 py-3" style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
          <DebtDimension label="accepted (risk-accepted)" dim={tdb.accepted} />
          <DebtDimension label="compensated (compensating controls)" dim={tdb.compensated} />
          <DebtDimension label="over time (created / broken trend)" dim={tdb.overTime} />
        </div>
      </Panel>

      {/* 3) Remediation prioritized by validated risk. */}
      <Panel icon={ListChecks} title="Remediation prioritized by validated risk">
        <div className="px-4 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          Confirmed-exploitable and on-a-confirmed-path items rank above merely-detected ones; each cites the validation that proves the risk.
        </div>
        {a.prioritized.length === 0 ? (
          <div className="px-4 py-5 font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>No remediation items for this scope.</div>
        ) : (
          a.prioritized.slice(0, 12).map((p) => (
            <div key={p.findingId} data-assurance-prioritized className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10, padding: "8px 16px", borderTop: "1px solid var(--k-line)", fontSize: 11 }}>
              <span style={{ color: p.validated ? "var(--k-red)" : "var(--k-faint)", minWidth: 70 }}>{p.validated ? "proven" : "detected"}</span>
              <span style={{ color: "var(--k-text)", flex: "1 1 240px" }}>{p.title}</span>
              <span style={{ color: "var(--k-faint)" }}>{p.validated && p.phaseLabel ? p.phaseLabel : ""}{p.pathsClosed ? ` · closes ${p.pathsClosed} path${p.pathsClosed === 1 ? "" : "s"}` : ""}</span>
            </div>
          ))
        )}
      </Panel>

      {/* 5) Compliance-grade evidence mapping. */}
      <Panel icon={ClipboardCheck} title="Compliance-grade evidence mapping">
        <div className="px-4 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          Validated results mapped to the validation/pentest requirements of the in-scope frameworks. Honest-unavailable where no validation exists yet; never assumed satisfied.
        </div>
        {a.compliance.map((c, i) => (
          <div key={i} data-assurance-compliance className="font-mono" style={{ display: "flex", flexWrap: "wrap", gap: 10, padding: "8px 16px", borderTop: "1px solid var(--k-line)", fontSize: 11 }}>
            <span style={{ color: "var(--k-text)", minWidth: 110 }}>{c.framework}</span>
            <span style={{ color: "var(--k-faint)", flex: "1 1 200px" }}>{c.control}</span>
            <span style={{ color: c.status === "validated" ? "var(--k-green)" : "var(--k-faint)", flex: "2 1 260px" }}>{c.statement}</span>
          </div>
        ))}
      </Panel>

      {/* X3 -- continuous audit-evidence: each control across 7 frameworks mapped to the VALIDATED findings that
          EVIDENCE it (evidenced / partial / not-evidenced / out-of-scope). Evidence toward controls, never a
          certification or a compliance grade. */}
      <AuditEvidencePanel audit={await auditEvidenceForScope(t.orgId, scope)} />
    </div>
  );
}
