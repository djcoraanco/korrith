import Link from "next/link";
import { Crosshair, Users, ShieldAlert, KeyRound, Route } from "lucide-react";

import { requireOperator } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import { impersonationKillChainForScope, type ImpersonationKillChainDomain } from "@/lib/agents/brand-impersonation-scan";
import { impersonationHttpProbeEnabled, type StageState } from "@/lib/agents/impersonation-lifecycle";
import { credentialExposureLifecycleForScope, type CredentialExposureItem, type CredentialExposureView } from "@/lib/agents/breach-data-validation";
import { adversaryDossierForScope, type AdversaryDossier, type PathConfidence } from "@/lib/agents/adversary-dossier";
import { adversaryRelevanceForScope, type AdversaryRelevance, type RelevanceSignalKey } from "@/lib/agents/exploitability-triage";
import { takedownRequestsForScope, type TakedownWorkflow, type TakedownLifecycleState } from "@/lib/agents/takedown-request";
import { undergroundChainForScope } from "@/lib/agents/underground-chain";
import { UndergroundChainPanel } from "@/components/cyber/underground-chain-panel";
import { TakedownActions } from "./takedown-client";
import { Panel } from "@/components/instrument/instrument";
import { ListOrdered, Gavel } from "lucide-react";

/*
 * Adversary View -- the impersonation kill chain (Phase 3.1). SURFACING for the brand-impersonation
 * capability's grounded lifecycle. Observation-only and honest-states throughout:
 *  - Each stage renders its real three-state: CONFIRMED (proved on real signal), CLEAR (verified genuinely
 *    absent), or UNKNOWN (not verified -- the HTTP probe is off, or a lookup errored/timed out). UNKNOWN is
 *    always rendered visibly as unknown/not-probed and NEVER as clear or absent, so a reader sees exactly
 *    what was and was not checked.
 *  - Only CONFIRMED weaponization/live signals count a domain as "armed".
 *  - Every shown domain is a CONFIRMED real lookalike; the honest candidate-vs-confirmed framing is shown as
 *    "N confirmed of M generated candidates checked".
 *  - Client sees its own brand's detail; the estate sees a per-client counts-only roll-up (no client's
 *    domain rows leak across the boundary). It moves no posture score.
 */
export const dynamic = "force-dynamic";

// An honest per-stage chip. UNKNOWN is amber and labelled, never shown as clear/absent.
function StageChip({ label, state, notProbed }: { label: string; state: StageState; notProbed?: boolean }) {
  const color = state === "confirmed" ? "var(--k-amber)" : state === "clear" ? "var(--k-faint)" : "var(--k-amber)";
  const border = state === "unknown" ? "1px dashed var(--k-amber)" : `1px solid ${state === "confirmed" ? "var(--k-amber)" : "var(--k-line)"}`;
  const text = state === "confirmed" ? `${label} ✓` : state === "clear" ? `${label} —` : `${label} ?`;
  const suffix = state === "unknown" ? (notProbed ? " unknown (not probed)" : " unknown") : "";
  return (
    <span className="font-mono" title={state === "unknown" ? "not verified -- never assumed absent" : state} style={{ fontSize: 9.5, color, border, padding: "1px 6px", borderRadius: 3, whiteSpace: "nowrap" }}>
      {text}{suffix}
    </span>
  );
}

function DomainRow({ d, first }: { d: ImpersonationKillChainDomain; first: boolean }) {
  const stageColor = d.stage === "live" ? "var(--k-red)" : d.stage === "weaponized" ? "var(--k-amber)" : "var(--k-sub)";
  return (
    <div style={{ borderTop: first ? "none" : "1px solid var(--k-line)", padding: "12px 20px" }}>
      <div className="flex flex-wrap items-center gap-3">
        <span style={{ width: 7, height: 7, borderRadius: 9, background: d.armed ? stageColor : "var(--k-line)", flex: "0 0 auto" }} />
        <span className="font-mono" style={{ fontSize: 12, color: "var(--k-text)", flex: "1 1 220px", minWidth: 0, overflowWrap: "anywhere" }}>{d.candidate}</span>
        <span className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)" }}>targets {d.brandDomain}</span>
        <span className="font-mono" style={{ fontSize: 10, color: "var(--k-sub)", border: "1px solid var(--k-line)", padding: "1px 6px", borderRadius: 3 }}>{d.technique}</span>
        <span className="font-mono" style={{ fontSize: 10, textTransform: "uppercase", letterSpacing: ".06em", color: stageColor }}>{d.stage}{d.armed ? " · armed" : ""}</span>
      </div>
      <div className="flex flex-wrap items-center gap-2" style={{ marginTop: 8 }}>
        <StageChip label="registered" state="confirmed" />
        <StageChip label="mail" state={d.mail} />
        <StageChip label="content" state={d.content} notProbed={!d.httpProbed} />
        <StageChip label="live kit" state={d.live} notProbed={!d.httpProbed} />
        <span className="font-mono" style={{ fontSize: 9.5, color: "var(--k-faint)" }}>severity {d.severity}</span>
        {d.peakStage !== d.stage ? <span className="font-mono" style={{ fontSize: 9.5, color: "var(--k-faint)" }}>peak: {d.peakStage}</span> : null}
      </div>
    </div>
  );
}

// The honest lifecycle chip for one credential exposure. exposed / unverified / proven-live / re-proven-closed
// render DISTINCTLY; a closure is shown only when genuinely earned -- never a fabricated closed.
function LifecycleBadge({ it }: { it: CredentialExposureItem }) {
  const spec =
    it.stage === "proven-live" ? { text: "PROVEN LIVE · armed", color: "var(--k-red)", border: "1px solid var(--k-red)" }
    : it.stage === "re-proven-closed" ? { text: "RE-PROVEN-CLOSED", color: "var(--k-green)", border: "1px solid var(--k-line)" }
    : it.unverified ? { text: "EXPOSED · unverified", color: "var(--k-amber)", border: "1px dashed var(--k-amber)" }
    : it.check === "checked-not-live" ? { text: "EXPOSED · not currently live", color: "var(--k-sub)", border: "1px solid var(--k-line)" }
    : { text: "EXPOSED · validation proposed", color: "var(--k-amber)", border: "1px solid var(--k-amber)" };
  const title = it.unverified ? "not verified -- no breach-intel/validator wired; never assumed closed" : it.stage === "re-proven-closed" ? "the leaked credential was re-checked through the governor and is proven dead" : it.stage;
  return <span className="font-mono" title={title} style={{ fontSize: 9.5, color: spec.color, border: spec.border, padding: "1px 6px", borderRadius: 3, whiteSpace: "nowrap" }}>{spec.text}</span>;
}

function CredExposureRow({ it, first }: { it: CredentialExposureItem; first: boolean }) {
  const dot = it.stage === "proven-live" ? "var(--k-red)" : it.stage === "re-proven-closed" ? "var(--k-green)" : it.unverified ? "var(--k-amber)" : "var(--k-line)";
  return (
    <div style={{ borderTop: first ? "none" : "1px solid var(--k-line)", padding: "12px 20px" }} className="flex flex-wrap items-center gap-3">
      <span style={{ width: 7, height: 7, borderRadius: 9, background: dot, flex: "0 0 auto" }} />
      <span className="font-mono" style={{ fontSize: 12, color: "var(--k-text)", flex: "1 1 240px", minWidth: 0, overflowWrap: "anywhere" }}>{it.title}</span>
      <LifecycleBadge it={it} />
      <span className="font-mono" style={{ fontSize: 9.5, color: "var(--k-faint)" }}>severity {it.severity}</span>
    </div>
  );
}

// The credential-exposure lifecycle section, both scopes. Client = its own exposures with honest lifecycle;
// estate = per-client COUNTS + estate-wide type PATTERNS only (no client's secret/fingerprint/detail leaks).
function CredentialExposureSection({ ce }: { ce: CredentialExposureView }) {
  const intro = (
    <div className="px-5 py-4" style={{ fontSize: 12.5, color: "var(--k-sub)", lineHeight: 1.7 }}>
      Continuous breach assurance tracks a leaked credential as a grounded lifecycle:
      <span style={{ color: "var(--k-text)" }}> exposed</span> (surfaced in a breach corpus, stored as a fingerprint, never the secret) &rarr;
      <span style={{ color: "var(--k-red)" }}> proven live</span> (a governor-gated check confirms it is still accepted) &rarr;
      <span style={{ color: "var(--k-green)" }}> re-proven-closed</span> (a real gated re-check proves it dead after rotation).
      A closure is asserted ONLY on a real re-proof; an un-checked exposure reads
      <span style={{ color: "var(--k-amber)" }}> unverified</span>, never closed. The &ldquo;prove if live&rdquo; path is
      {ce.validatorAvailable ? " wired" : " NOT wired (no breach-intel source), so un-checked exposures read unverified"}.
      This moves no posture score.
    </div>
  );
  const armed = ce.counts.provenLive;
  const right = <span className="font-mono" style={{ fontSize: 11, color: armed > 0 ? "var(--k-red)" : "var(--k-faint)" }}>{ce.counts.total} exposed · {armed} proven live · {ce.counts.closed} closed</span>;

  if (ce.scope === "client") {
    return (
      <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-cred-exposure data-scope="client">
        <Panel icon={KeyRound} title="Credential-exposure lifecycle" right={right}>
          {intro}
          <div className="px-5 py-2 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>
            {ce.counts.total} leaked-credential exposure{ce.counts.total === 1 ? "" : "s"} for this client&apos;s own assets. The secret is never stored (fingerprint only); a closure is earned only when a gated re-check proves the credential dead.
          </div>
        </Panel>
        <Panel title="Exposures">
          {ce.items.length === 0 ? (
            <div className="px-5 py-8 font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
              {ce.validatorAvailable ? "No credential exposures for this client. Honest-empty." : "No credential exposures surfaced. With no breach-intel source wired this reads honest-unavailable, not a clean bill."}
            </div>
          ) : (
            ce.items.map((it, i) => <CredExposureRow key={it.findingId} it={it} first={i === 0} />)
          )}
        </Panel>
      </div>
    );
  }

  const rows = ce.rollup.filter((r) => r.total > 0);
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-cred-exposure data-scope="estate">
      <Panel icon={KeyRound} title="Credential-exposure lifecycle — portfolio" right={right}>
        {intro}
        <div className="px-5 py-2 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>
          A per-client roll-up of COUNTS ONLY, plus estate-wide exposure-type patterns. No single client&apos;s leaked credential, fingerprint, or finding detail is shown here; open a client profile to see its own lifecycle.
        </div>
        {ce.patterns.length > 0 ? (
          <div className="px-5 py-2 font-mono flex flex-wrap gap-2" style={{ fontSize: 10, color: "var(--k-sub)", borderTop: "1px solid var(--k-line)" }}>
            {ce.patterns.map((p) => <span key={p.exposureType} style={{ border: "1px solid var(--k-line)", padding: "1px 6px", borderRadius: 3 }}>{p.exposureType} ×{p.count}</span>)}
          </div>
        ) : null}
      </Panel>
      <Panel icon={Users} title="Per-client exposure roll-up" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{rows.length} client{rows.length === 1 ? "" : "s"} with exposures</span>}>
        {rows.length === 0 ? (
          <div className="px-5 py-8 font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>No credential exposures across the portfolio (honest-empty / honest-unavailable).</div>
        ) : (
          rows.map((c, i) => (
            <div key={c.clientId} className="flex flex-wrap items-center gap-3 px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
              {c.provenLive > 0 ? <ShieldAlert size={13} color="var(--k-red)" /> : <Users size={13} color="var(--k-faint)" />}
              <span style={{ fontSize: 14, flex: "1 1 200px", minWidth: 0, color: "var(--k-text)" }}>{c.clientName}</span>
              <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", width: 96, textAlign: "right" }}>{c.total} exposed</span>
              <span className="font-mono" style={{ fontSize: 11, color: c.provenLive > 0 ? "var(--k-red)" : "var(--k-faint)", width: 96, textAlign: "right" }}>{c.provenLive} live</span>
              <span className="font-mono" style={{ fontSize: 11, color: "var(--k-green)", width: 80, textAlign: "right" }}>{c.closed} closed</span>
              <span className="font-mono" style={{ fontSize: 11, color: c.unverified > 0 ? "var(--k-amber)" : "var(--k-faint)", width: 96, textAlign: "right" }}>{c.unverified} unverified</span>
            </div>
          ))
        )}
      </Panel>
    </div>
  );
}

// An honest confidence chip for the reasoned path. A HYPOTHESIS reads clearly as lower-confidence, never a
// confirmed breach; proven/corroborated are distinct and only earned on real evidence.
function ConfidenceChip({ c }: { c: PathConfidence }) {
  const spec =
    c === "proven" ? { text: "PROVEN", color: "var(--k-red)", border: "1px solid var(--k-red)" }
    : c === "corroborated" ? { text: "CORROBORATED", color: "var(--k-amber)", border: "1px solid var(--k-amber)" }
    : { text: "HYPOTHESIS · lower confidence", color: "var(--k-sub)", border: "1px dashed var(--k-sub)" };
  return <span className="font-mono" title={c === "hypothesis" ? "grounded in real exposure but not corroborated -- never a confirmed breach" : c} style={{ fontSize: 9.5, color: spec.color, border: spec.border, padding: "1px 6px", borderRadius: 3, whiteSpace: "nowrap" }}>{spec.text}</span>;
}

// The adversary's-eye dossier section. Client = footprint + reasoned path with VISIBLE grounding (each step
// links its underlying real finding). Estate = portfolio threat picture + shared-infra patterns, walled.
// `titleById` resolves each backing finding id to its title so grounding is shown and clickable.
function DossierSection({ d, titleById }: { d: AdversaryDossier; titleById: Map<string, string> }) {
  const intro = (
    <div className="px-5 py-4" style={{ fontSize: 12.5, color: "var(--k-sub)", lineHeight: 1.7 }}>
      The adversary&apos;s-eye dossier composes the real outside-in signal (exposed services, leaked credentials, lookalikes) into the view a real external attacker has, and reasons the most likely
      <span style={{ color: "var(--k-text)" }}> path in</span>. Every step is
      <span style={{ color: "var(--k-text)" }}> grounded</span> in a real finding (shown and linked below), and the path&apos;s severity is
      <span style={{ color: "var(--k-text)" }}> bounded by evidence</span>: an uncorroborated path reads as a
      <span style={{ color: "var(--k-sub)" }}> hypothesis</span>, never a confirmed breach. Any validation is authorization-gated. This moves no posture score.
    </div>
  );

  if (d.scope === "client") {
    return (
      <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-dossier data-scope="client">
        <Panel icon={Route} title="Adversary's-eye dossier" right={d.mostLikelyPathIn ? <ConfidenceChip c={d.mostLikelyPathIn.confidence} /> : <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{d.footprint.length} exposures</span>}>
          {intro}
        </Panel>

        <Panel title="Most likely path in">
          {d.mostLikelyPathIn === null ? (
            <div className="px-5 py-8 font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>{d.empty ? "An external attacker sees no correlatable way in from the current real signal. Honest-empty: no path is invented." : "Outside-in exposures exist, but no single reasoned path in yet."}</div>
          ) : (
            <div className="px-5 py-4">
              <div className="flex flex-wrap items-center gap-3" style={{ marginBottom: 6 }}>
                <span style={{ fontSize: 14, color: "var(--k-text)" }}>{d.mostLikelyPathIn.title}</span>
                <ConfidenceChip c={d.mostLikelyPathIn.confidence} />
                <span className="font-mono" style={{ fontSize: 10, textTransform: "uppercase", letterSpacing: ".06em", color: d.mostLikelyPathIn.confidence === "hypothesis" ? "var(--k-sub)" : d.mostLikelyPathIn.confidence === "proven" ? "var(--k-red)" : "var(--k-amber)" }}>severity {d.mostLikelyPathIn.severity}</span>
              </div>
              <div className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", marginBottom: 12 }}>{d.mostLikelyPathIn.framing}</div>
              <ol style={{ display: "flex", flexDirection: "column", gap: 10, paddingLeft: 0, listStyle: "none" }}>
                {d.mostLikelyPathIn.steps.map((s, i) => (
                  <li key={i} style={{ borderLeft: "2px solid var(--k-line)", paddingLeft: 12 }}>
                    <div style={{ fontSize: 12.5, color: "var(--k-text)" }}><span className="font-mono" style={{ color: "var(--k-faint)" }}>{i + 1}.</span> {s.text}</div>
                    {/* VISIBLE GROUNDING: each step shows and links its underlying real finding. */}
                    <div style={{ fontSize: 10.5, color: "var(--k-sub)", marginTop: 3 }}>
                      &#8627; grounded in {s.findingIds.map((id, j) => (
                        <span key={id}>{j > 0 ? ", " : ""}<Link href={`/cybersecurity/finding/${id}`} className="font-mono" style={{ color: "var(--k-cyan)", textDecoration: "underline" }}>{titleById.get(id) ?? "(finding)"}</Link></span>
                      ))}
                    </div>
                  </li>
                ))}
              </ol>
              <div className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", marginTop: 14 }}>
                Remediation: {d.mostLikelyPathIn.remediation}
                {d.mostLikelyPathIn.proposedValidation ? " · a gated validation of this path is PROPOSED only — it runs nothing without an armed, in-scope authorization through the governor." : ""}
              </div>
            </div>
          )}
        </Panel>

        {d.footprint.length > 0 ? (
          <Panel title="External footprint" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{d.footprint.length} exposure{d.footprint.length === 1 ? "" : "s"}</span>}>
            {d.footprint.map((v, i) => (
              <div key={i} className="flex flex-wrap items-center gap-3 px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
                <span className="font-mono" style={{ fontSize: 12, color: "var(--k-text)", flex: "1 1 240px", minWidth: 0, overflowWrap: "anywhere" }}>{v.label}</span>
                <span className="font-mono" style={{ fontSize: 10, color: "var(--k-sub)", border: "1px solid var(--k-line)", padding: "1px 6px", borderRadius: 3 }}>{v.kind}</span>
                <ConfidenceChip c={v.confidence} />
                <span className="font-mono" style={{ fontSize: 9.5, color: "var(--k-faint)" }}>severity {v.severity}</span>
              </div>
            ))}
          </Panel>
        ) : null}
      </div>
    );
  }

  const rows = d.rollup;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-dossier data-scope="estate">
      <Panel icon={Route} title="Adversary's-eye dossier — portfolio threat picture" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{rows.length} targeted · {d.sharedPatterns.length} shared pattern{d.sharedPatterns.length === 1 ? "" : "s"}</span>}>
        {intro}
        <div className="px-5 py-2 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>
          Which clients are targeted and the shared attacker infrastructure across the fleet. COUNTS + PATTERNS only — no single client&apos;s domains, secrets, or finding detail crosses this boundary. Open a client profile for its own dossier.
        </div>
      </Panel>

      {d.sharedPatterns.length > 0 ? (
        <Panel icon={ShieldAlert} title="Shared-infrastructure patterns (fleet-wide)">
          {d.sharedPatterns.map((p, i) => (
            <div key={i} className="flex flex-wrap items-center gap-3 px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
              <span style={{ fontSize: 13, flex: "1 1 220px", minWidth: 0, color: "var(--k-text)" }}>{p.pattern}</span>
              <span className="font-mono" style={{ fontSize: 10, color: "var(--k-sub)", border: "1px solid var(--k-line)", padding: "1px 6px", borderRadius: 3 }}>{p.kind}</span>
              <span className="font-mono" style={{ fontSize: 11, color: "var(--k-amber)" }}>{p.clientCount} clients</span>
            </div>
          ))}
        </Panel>
      ) : null}

      <Panel icon={Users} title="Targeted clients" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{rows.length} client{rows.length === 1 ? "" : "s"}</span>}>
        {rows.length === 0 ? (
          <div className="px-5 py-8 font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>No portfolio outside-in threat signal in scope (honest-empty).</div>
        ) : (
          rows.map((c, i) => (
            <div key={c.clientId} className="flex flex-wrap items-center gap-3 px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
              {c.corroboratedCount > 0 ? <ShieldAlert size={13} color="var(--k-amber)" /> : <Users size={13} color="var(--k-faint)" />}
              <span style={{ fontSize: 14, flex: "1 1 200px", minWidth: 0, color: "var(--k-text)" }}>{c.clientName}</span>
              <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", width: 110, textAlign: "right" }}>{c.entryVectorCount} exposures</span>
              <span className="font-mono" style={{ fontSize: 11, color: c.corroboratedCount > 0 ? "var(--k-amber)" : "var(--k-faint)", width: 110, textAlign: "right" }}>{c.corroboratedCount} corroborated</span>
              <span className="font-mono" style={{ fontSize: 10, textTransform: "uppercase", color: "var(--k-faint)", width: 90, textAlign: "right" }}>{c.topConfidence}</span>
            </div>
          ))
        )}
      </Panel>
    </div>
  );
}

// C2 -- exploitation-relevance ranking. Findings SEQUENCED by grounded exploitation signal, each showing its
// BASIS visibly (the real contributing signals -- KEV / EPSS / reachable / severity), never a bare rank number.
// The actor-attribution dimension renders as a deliberate HONEST REFUSAL (a principled stance against fabricated
// threat attribution), NOT a locked-feature teaser. Moves no posture score.
const SIGNAL_LABEL: Record<RelevanceSignalKey, string> = {
  "proven-exploitable": "proven-exploitable",
  "actively-exploited": "actively-exploited",
  "known-ransomware": "known-ransomware",
  "internet-reachable": "internet-reachable",
  epss: "EPSS",
  "reachable-in-code": "reachable-in-code",
  "high-severity": "high-severity",
};
function RelevanceSection({ r }: { r: AdversaryRelevance }) {
  // The honest refusal, rendered as a principled stance (neutral tone), never a "coming soon / upgrade to unlock".
  const attribution = (
    <div className="px-5 py-3 font-mono" data-actor-attribution style={{ fontSize: 10.5, color: "var(--k-sub)", borderTop: "1px solid var(--k-line)", lineHeight: 1.7 }}>
      <span style={{ color: "var(--k-text)" }}>Named-actor attribution: not asserted — by design.</span> Relevance here is derived from grounded exploitation signal (KEV, EPSS, exposure-graph reachability, Layer&nbsp;3 proof, severity), never attributed to a named threat actor (&ldquo;APT-X targets you&rdquo;) without a real cited source. This is a deliberate stance against fabricated threat attribution, not a missing feature.
    </div>
  );
  const intro = (
    <div className="px-5 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", lineHeight: 1.7 }}>
      Findings sequenced by <span style={{ color: "var(--k-text)" }}>grounded exploitation relevance</span> — each carries its <span style={{ color: "var(--k-text)" }}>basis</span> (the real contributing signals), not an opaque rank. A finding with no exploitation signal is not hidden and not inflated; it sorts to the bottom on severity alone. A prioritization lens; it moves no posture score.
    </div>
  );
  if (r.scope === "estate") {
    // Estate: counts only (which signals are present across the book), no single client's finding crosses.
    return (
      <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-relevance data-scope="estate">
        <Panel icon={ListOrdered} title="Exploitation-relevance ranking — portfolio" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{r.total} finding{r.total === 1 ? "" : "s"}</span>}>
          {intro}
          <div className="px-5 py-3" style={{ display: "flex", flexWrap: "wrap", gap: 12, borderTop: "1px solid var(--k-line)" }}>
            {(Object.keys(SIGNAL_LABEL) as RelevanceSignalKey[]).map((s) => (
              <span key={s} data-relevance-signal={s} className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}><span style={{ color: r.signalCounts[s] > 0 ? "var(--k-amber)" : "var(--k-faint)", fontSize: 15 }}>{r.signalCounts[s]}</span> {SIGNAL_LABEL[s]}</span>
            ))}
          </div>
          <div className="px-5 py-2 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>Counts only across the book — no single client&apos;s finding detail crosses. Open a client to see its ranked list with per-finding basis.</div>
          {attribution}
        </Panel>
      </div>
    );
  }
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-relevance data-scope="client">
      <Panel icon={ListOrdered} title="Exploitation-relevance ranking" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{r.total} finding{r.total === 1 ? "" : "s"} ranked</span>}>
        {intro}
        {r.empty ? (
          <div className="px-5 py-8 font-mono" data-relevance-empty style={{ fontSize: 12, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>No open security findings to rank for this scope. Honest-empty.</div>
        ) : (
          r.ranked.map((f) => (
            <div key={f.findingId} data-relevance-item className="font-mono" style={{ padding: "10px 20px", borderTop: "1px solid var(--k-line)" }}>
              <div className="flex flex-wrap items-center gap-3">
                <span style={{ fontSize: 11, color: "var(--k-faint)", width: 28 }}>#{f.rank}</span>
                <Link href={`/cybersecurity/finding/${f.findingId}`} style={{ fontSize: 12, color: "var(--k-text)", flex: "1 1 240px", minWidth: 0 }}>{f.title}</Link>
                <span style={{ fontSize: 10, color: "var(--k-sub)" }}>{f.severity}</span>
              </div>
              {/* THE BASIS, rendered VISIBLY -- this is the point: transparent grounded prioritization. */}
              <div data-relevance-basis style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 6 }}>
                {f.basis.length === 0 ? (
                  <span style={{ fontSize: 9.5, color: "var(--k-faint)", fontStyle: "italic" }}>no exploitation signal — ranked by severity alone (honestly sparse, not inflated)</span>
                ) : (
                  f.basis.map((b, i) => <span key={i} style={{ fontSize: 9.5, color: "var(--k-amber)", border: "1px solid var(--k-line)", padding: "1px 6px", borderRadius: 3 }}>{b}</span>)
                )}
              </div>
            </div>
          ))
        )}
        {attribution}
      </Panel>
    </div>
  );
}

// D6 -- takedown / removal-request lifecycle tones + labels. The LOAD-BEARING rule: submitted / acknowledged
// render as in-progress (amber, "not removed"); only ACTIONED renders as removed (green), and it shows its
// confirmation. A client never sees their leak shown as gone unless it is confirmed gone.
const TAKEDOWN_TONE: Record<TakedownLifecycleState["state"], string> = {
  prepared: "var(--k-faint)", authorized: "var(--k-amber)", submitted: "var(--k-amber)", acknowledged: "var(--k-amber)", actioned: "var(--k-green)", rejected: "var(--k-red)", "no-response": "var(--k-faint)",
};
const TAKEDOWN_LABEL: Record<TakedownLifecycleState["state"], string> = {
  prepared: "prepared — not yet authorized", authorized: "authorized to send", submitted: "submitted — awaiting outcome (not removed)", acknowledged: "acknowledged — awaiting removal (not removed)", actioned: "removed — confirmed", rejected: "rejected — not removed", "no-response": "no response — not removed",
};

function TakedownRow({ r }: { r: TakedownWorkflow["requests"][number] }) {
  const lc = r.lifecycle;
  return (
    <div data-takedown-request data-takedown-state={lc.state} className="px-5 py-3" style={{ borderTop: "1px solid var(--k-line)", display: "flex", flexDirection: "column", gap: 6 }}>
      <div className="flex flex-wrap items-baseline gap-3">
        <span style={{ fontSize: 12, color: "var(--k-text)", flex: "1 1 260px" }}>{r.targetLabel}</span>
        <span data-takedown-lifecycle className="font-mono" style={{ fontSize: 10.5, color: TAKEDOWN_TONE[lc.state] }}>{TAKEDOWN_LABEL[lc.state]}</span>
      </div>
      {lc.state === "actioned" ? (
        <div className="font-mono" data-takedown-confirmation style={{ fontSize: 10, color: "var(--k-green)", lineHeight: 1.6 }}>Confirmed removed{lc.confirmedGoneAt ? ` on ${lc.confirmedGoneAt.slice(0, 10)}` : ""} — confirmation reference: {lc.confirmationRef}</div>
      ) : lc.state === "submitted" ? (
        <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", lineHeight: 1.6 }}>Submitted by {lc.submittedBy} (authorized by {lc.authorizedBy}). Awaiting outcome — this is NOT confirmed removed.</div>
      ) : lc.state === "rejected" ? (
        <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", lineHeight: 1.6 }}>Rejected: {lc.reason}. Not removed.</div>
      ) : null}
      <details data-takedown-package>
        <summary className="font-mono" style={{ fontSize: 10, color: "var(--k-sub)", cursor: "pointer" }}>Prepared request (copy to submit)</summary>
        <div className="font-mono" style={{ fontSize: 9.5, color: "var(--k-faint)", lineHeight: 1.6, paddingTop: 4 }}>
          {r.package.evidence.map((e, i) => <div key={i}>· {e}</div>)}
          <div style={{ marginTop: 4, color: "var(--k-sub)" }}>{r.package.requestText}</div>
        </div>
      </details>
      <TakedownActions targetRef={r.targetRef} lifecycle={lc} />
    </div>
  );
}

function TakedownSection({ wf }: { wf: TakedownWorkflow }) {
  if (wf.scope === "estate") {
    return (
      <Panel icon={Gavel} title="Takedown / removal requests — portfolio" right={<span className="font-mono" style={{ fontSize: 11, color: wf.candidateCount > 0 ? "var(--k-amber)" : "var(--k-faint)" }}>{wf.candidateCount} candidate{wf.candidateCount === 1 ? "" : "s"}</span>}>
        <div className="px-5 py-4 font-mono" data-takedown data-scope="estate" style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.7 }}>
          {wf.candidateCount} armed lookalike takedown candidate{wf.candidateCount === 1 ? "" : "s"} across the portfolio (counts only — a client&rsquo;s targets and request detail never cross the estate boundary). Open a client to prepare and track its removal requests. Korrith prepares and tracks; a send is a deliberate human-authorized action and Korrith does not transmit in a client&rsquo;s name.
        </div>
      </Panel>
    );
  }
  return (
    <Panel icon={Gavel} title="Takedown / removal requests" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{wf.requests.length} request{wf.requests.length === 1 ? "" : "s"}</span>}>
      <div className="px-5 py-3 font-mono" data-takedown data-scope="client" style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.7 }}>
        Prepared removal requests for confirmed, armed lookalikes. A send is a deliberate human-authorized action in your name — Korrith prepares and tracks, it does not transmit. A request reads <span style={{ color: "var(--k-amber)" }}>submitted</span> until removal is <span style={{ color: "var(--k-green)" }}>confirmed by a re-scan</span>; it is never shown removed before then.
      </div>
      {wf.requests.length === 0 ? (
        <div className="px-5 py-8 font-mono" data-takedown-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>No takedown candidates for this scope yet. Honest-empty — no armed lookalike to request removal of, not a fabricated all-clear.</div>
      ) : (
        wf.requests.map((r) => <TakedownRow key={r.targetRef} r={r} />)
      )}
    </Panel>
  );
}

export default async function AdversaryViewPage() {
  const t = await requireOperator();
  const scope = await getActiveScope(t);
  const kc = await impersonationKillChainForScope(t.orgId, scope);
  const ce = await credentialExposureLifecycleForScope(t.orgId, scope);
  const dossier = await adversaryDossierForScope(t.orgId, scope);
  const relevance = await adversaryRelevanceForScope(t.orgId, scope);
  const takedown = await takedownRequestsForScope(t.orgId, scope);
  const chain = await undergroundChainForScope(t.orgId, scope);
  // Resolve the backing finding titles so the reasoned-path grounding is shown and clickable.
  const dossierIds = new Set<string>();
  if (dossier.mostLikelyPathIn) for (const s of dossier.mostLikelyPathIn.steps) for (const id of s.findingIds) dossierIds.add(id);
  for (const v of dossier.footprint) for (const id of v.findingIds) dossierIds.add(id);
  const dossierTitleById = new Map(
    (dossierIds.size ? await prisma.insight.findMany({ where: { orgId: t.orgId, id: { in: [...dossierIds] } }, select: { id: true, title: true } }) : []).map((r) => [r.id, r.title] as const)
  );
  const httpOn = impersonationHttpProbeEnabled();

  const intro = (
    <div className="px-5 py-4" style={{ fontSize: 12.5, color: "var(--k-sub)", lineHeight: 1.7 }}>
      The impersonation kill chain tracks lookalike domains over time as a grounded, observation-only lifecycle:
      <span style={{ color: "var(--k-text)" }}> registered</span> (it exists) &rarr;
      <span style={{ color: "var(--k-amber)" }}> weaponized</span> (mail-configured, or serving the brand&apos;s content) &rarr;
      <span style={{ color: "var(--k-red)" }}> live</span> (a credential kit). Each stage reads
      <span style={{ color: "var(--k-amber)" }}> confirmed</span>,
      <span style={{ color: "var(--k-faint)" }}> clear</span>, or
      <span style={{ color: "var(--k-amber)" }}> unknown</span> from real probe evidence; an unverified stage reads
      unknown, never clear. DNS + MX are checked by default (public infrastructure); the HTTP page probe is
      {httpOn ? " ON" : " OFF"} by default (fetching a lookalike&apos;s own page is a direct connection to attacker
      infrastructure), so with it off the content/live stages read <span style={{ color: "var(--k-amber)" }}>unknown (not probed)</span>,
      never absent. This is external-threat intelligence and moves no posture score.
    </div>
  );

  const emptyNote = kc.lastRunStatus === "unavailable"
    ? "The last impersonation run was unavailable, so no lookalikes were confirmed. This is honest-unavailable, not a clean bill."
    : kc.lastRunStatus == null
      ? "No impersonation run for this scope yet. The surface reads honest-empty until the first sweep."
      : "No confirmed lookalike domains for this scope. Honest-empty: a run completed and found none.";

  if (scope.kind === "client") {
    return (
      <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-adversary-view data-scope="client">
        <UndergroundChainPanel chain={chain} />
        <Panel icon={Crosshair} title={`Impersonation kill chain — ${scope.clientName}`} right={<span className="font-mono" style={{ fontSize: 11, color: kc.armedCount > 0 ? "var(--k-amber)" : "var(--k-faint)" }}>{kc.domainCount} confirmed · {kc.armedCount} armed</span>}>
          {intro}
          <div className="px-5 py-2 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>
            {kc.domainCount} confirmed real lookalike{kc.domainCount === 1 ? "" : "s"} of {kc.candidatesChecked} generated candidate{kc.candidatesChecked === 1 ? "" : "s"} checked (a generated permutation is a candidate, never a finding, until a real signal confirms it).
          </div>
        </Panel>

        <Panel title="Confirmed lookalike domains">
          {kc.domains.length === 0 ? (
            <div className="px-5 py-8 font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>{emptyNote}</div>
          ) : (
            kc.domains.map((d, i) => <DomainRow key={d.candidate} d={d} first={i === 0} />)
          )}
        </Panel>

        <TakedownSection wf={takedown} />

        <CredentialExposureSection ce={ce} />
        <DossierSection d={dossier} titleById={dossierTitleById} />
        <RelevanceSection r={relevance} />
      </div>
    );
  }

  // Estate: per-client counts-only roll-up (no single client's domain rows).
  const rows = kc.rollup.filter((r) => r.domainCount > 0);
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-adversary-view data-scope="estate">
      <UndergroundChainPanel chain={chain} />
      <Panel icon={Crosshair} title="Impersonation kill chain — portfolio" right={<span className="font-mono" style={{ fontSize: 11, color: kc.armedCount > 0 ? "var(--k-amber)" : "var(--k-faint)" }}>{kc.domainCount} confirmed · {kc.armedCount} armed</span>}>
        {intro}
        <div className="px-5 py-2 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>
          A per-client roll-up of COUNTS ONLY. No single client&apos;s lookalike detail is shown here; open a client profile to see its own kill chain.
        </div>
      </Panel>

      <Panel icon={Users} title="Per-client impersonation roll-up" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{rows.length} client{rows.length === 1 ? "" : "s"} with confirmed lookalikes</span>}>
        {rows.length === 0 ? (
          <div className="px-5 py-8 font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>{emptyNote}</div>
        ) : (
          rows.map((c, i) => (
            <div key={c.clientId} className="flex flex-wrap items-center gap-3 px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
              {c.armedCount > 0 ? <ShieldAlert size={13} color="var(--k-amber)" /> : <Users size={13} color="var(--k-faint)" />}
              <span style={{ fontSize: 14, flex: "1 1 200px", minWidth: 0, color: "var(--k-text)" }}>{c.clientName}</span>
              <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", width: 120, textAlign: "right" }}>{c.domainCount} lookalike{c.domainCount === 1 ? "" : "s"}</span>
              <span className="font-mono" style={{ fontSize: 11, color: c.armedCount > 0 ? "var(--k-amber)" : "var(--k-faint)", width: 90, textAlign: "right" }}>{c.armedCount} armed</span>
              <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)", width: 70, textAlign: "right" }}>{c.newCount} new</span>
            </div>
          ))
        )}
      </Panel>

      <TakedownSection wf={takedown} />

      <CredentialExposureSection ce={ce} />
      <DossierSection d={dossier} titleById={dossierTitleById} />
      <RelevanceSection r={relevance} />
    </div>
  );
}
