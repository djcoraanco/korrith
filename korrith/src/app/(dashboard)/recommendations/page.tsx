import { Lightbulb, Wrench, Microscope, Crosshair, Route, ArrowRight, ShieldAlert, Radar, Timer } from "lucide-react";

import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { buildRecommendations, type Recommendation } from "@/lib/agents/recommendations";
import { Panel, toneColor } from "@/components/instrument/instrument";
import { NavLink } from "@/components/loader/nav-link";

/*
 * Argus recommendations: a prioritized, forward-looking action list, on BOTH profiles. Four grounded
 * categories: REMEDIATE NOW (the min fix set), ASSESS DEEPER (coverage gaps), VALIDATE (active,
 * propose-only, gated) and ANTICIPATE (2 to 3 steps ahead over the real graph).
 *
 * SAFETY LINE: Argus PROPOSES, the gated engine EXECUTES. This page NEVER runs an active test. Every
 * active item shows the gate decision PREVIEW: ALLOWED links out to the existing gated engine to run
 * it; DENIED shows the precise reason and an "authorize to run" route to /active-testing. The page
 * recomputes from live grounded state on each load (the honest learning loop). Client-boundary-safe:
 * a client sees only its own scope, plain language, and no operational or estate-internal item.
 */
export const dynamic = "force-dynamic";

function PriorityChip({ rec }: { rec: Recommendation }) {
  return (
    <span className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", border: "1px solid var(--k-line)", borderRadius: 3, padding: "1px 6px", whiteSpace: "nowrap" }}>
      {rec.priorityLabel}
    </span>
  );
}

// The action affordance for a recommendation. NEVER executes here: it renders the gate decision and
// links to the existing gated engine (ALLOWED) or to /active-testing to authorize (DENIED).
function Affordance({ rec }: { rec: Recommendation }) {
  const a = rec.action;
  if (a.kind === "remediate" || a.kind === "anticipate-fix") {
    return (
      <NavLink href={`/cybersecurity/finding/${a.findingId}`} className="font-mono" data-rec-action="remediate" style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 11, color: "var(--k-blue)", whiteSpace: "nowrap" }}>
        open finding <ArrowRight size={12} />
      </NavLink>
    );
  }
  if (a.kind === "assess") {
    return (
      <NavLink href={a.href} className="font-mono" data-rec-action="assess" style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 11, color: "var(--k-blue)", whiteSpace: "nowrap" }}>
        {a.what === "install-host-agent" ? "install host agent" : a.what === "re-sweep" ? "re-sweep" : "restore coverage"} <ArrowRight size={12} />
      </NavLink>
    );
  }
  // emerging "act now": open the matched finding (the pre-emptive fix), the source link, and the
  // propose-only gate state, exactly like the other active items.
  if (a.kind === "emerging") {
    return (
      <span style={{ display: "inline-flex", flexDirection: "column", alignItems: "flex-end", gap: 4 }}>
        <NavLink href={`/cybersecurity/finding/${a.findingId}`} className="font-mono" data-rec-action="emerging" data-gate-allowed={a.gate.allowed ? "true" : "false"} style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 11, color: "var(--k-red)", whiteSpace: "nowrap" }}>
          act now: open finding <ArrowRight size={12} />
        </NavLink>
        <a href={a.sourceUrl} target="_blank" rel="noopener noreferrer" className="font-mono" style={{ fontSize: 10, color: "var(--k-blue)" }}>source</a>
      </span>
    );
  }
  // validate / anticipate-validate: PROPOSE-ONLY. Render the gate decision preview.
  const gate = a.gate;
  if (gate.allowed) {
    return (
      <NavLink href={`/cybersecurity/finding/${a.findingId}`} className="font-mono" data-rec-action="validate" data-gate-allowed="true" style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 11, color: "var(--k-amber)", whiteSpace: "nowrap" }}>
        run (gated) <ArrowRight size={12} />
      </NavLink>
    );
  }
  return (
    <NavLink href="/active-testing" className="font-mono" data-rec-action="authorize" data-gate-allowed="false" title={gate.reason} style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 11, color: "var(--k-faint)", whiteSpace: "nowrap" }}>
      authorize to run <ArrowRight size={12} />
    </NavLink>
  );
}

function RecRow({ rec }: { rec: Recommendation }) {
  const denied = (rec.action.kind === "validate" || rec.action.kind === "anticipate-validate" || rec.action.kind === "emerging") && !rec.action.gate.allowed;
  return (
    <div data-rec-item data-rec-category={rec.category} data-anticipated={rec.anticipated ? "true" : "false"} className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "flex-start", gap: 10, padding: "11px 16px", borderTop: "1px solid var(--k-line)" }}>
      <div style={{ flex: "1 1 360px", minWidth: 0 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <span style={{ fontSize: 12.5, color: "var(--k-text)" }}>{rec.title}</span>
          {rec.knownExploited ? (
            <span data-kev-label style={{ fontSize: 10, color: "var(--k-red)", border: "1px solid var(--k-red)", borderRadius: 3, padding: "1px 6px" }}>known-exploited (CISA KEV)</span>
          ) : null}
          {rec.emerging ? (
            <span data-emerging-label style={{ fontSize: 10, color: "var(--k-red)", border: "1px solid var(--k-red)", borderRadius: 3, padding: "1px 6px" }}>emerging threat</span>
          ) : rec.anticipated ? (
            <span data-anticipated-label style={{ fontSize: 10, color: "var(--k-cyan)", border: "1px solid var(--k-line)", borderRadius: 3, padding: "1px 6px" }}>anticipated</span>
          ) : null}
        </div>
        {rec.knownExploited && rec.kevDeadline ? <div data-kev-deadline style={{ fontSize: 10, color: rec.kevDeadline.includes("OVERDUE") ? "var(--k-red)" : "var(--k-amber)", marginTop: 2 }}>{rec.kevDeadline}</div> : null}
        <div style={{ fontSize: 11, color: "var(--k-sub)", marginTop: 4, lineHeight: 1.6 }}>{rec.explanation}</div>
        <div style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 4 }}>
          grounded in {rec.derivedFrom.length} real signal{rec.derivedFrom.length === 1 ? "" : "s"}
          {denied ? " · gated: authorization required" : ""}
        </div>
      </div>
      <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-end", gap: 6 }}>
        <PriorityChip rec={rec} />
        <Affordance rec={rec} />
      </div>
    </div>
  );
}

function Section({ icon: Icon, title, subtitle, items, emptyText, emptyAttr }: { icon: typeof Wrench; title: string; subtitle: string; items: Recommendation[]; emptyText: string; emptyAttr: string }) {
  return (
    <Panel icon={Icon} title={title} right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{items.length}</span>}>
      <div className="px-4 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: items.length ? "1px solid var(--k-line)" : "none", lineHeight: 1.6 }}>{subtitle}</div>
      {items.length === 0 ? (
        <div className="px-4 py-5 font-mono" data-rec-empty={emptyAttr} style={{ fontSize: 12, color: "var(--k-faint)" }}>{emptyText}</div>
      ) : (
        items.map((r) => <RecRow key={r.id} rec={r} />)
      )}
    </Panel>
  );
}

export default async function RecommendationsPage() {
  const t = await requireTenant();
  const scope = await getActiveScope(t);
  const recs = await buildRecommendations(t.orgId, scope);
  const isClient = recs.scope === "client";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-recommendations-page data-scope={recs.scope}>
      <Panel icon={Lightbulb} title={`Argus recommends${isClient ? ` · ${recs.scopeLabel}` : ""}`}>
        <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.6 }}>
          {isClient
            ? "A prioritized, plain-language action list for your scope, recomputed live each time you open this page. Argus proposes; nothing active runs unless you authorize it."
            : "A prioritized, forward-looking action list across the portfolio, recomputed live from grounded sweep and host-agent evidence on each load. Argus PROPOSES and the gated engine EXECUTES: every active item shows its gate decision and never runs from this page."}
        </div>
      </Panel>

      {/* Threat-weighted intelligence (fusion + prediction + AI-speed). Grounded ordering overlay; it
          moves no score and no severity. Honest-empty when nothing external matches this scope. */}
      <Panel icon={Radar} title="Threat-weighted intelligence" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{recs.threatIntel.fusion.length} active · {recs.threatIntel.predictions.length} predicted</span>}>
        <div className="px-4 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          What is actually being weaponized against this scope right now, the likely next move, and the time-to-act against the collapsing exploit window. Grounded in real external matches only; it ranks priority, it never moves the score or a severity. Honest-empty when nothing real matches.
        </div>
        {recs.threatIntel.empty ? (
          <div className="px-4 py-5 font-mono" data-threat-intel-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>Nothing external matches this scope right now. This is the honest, common state, not manufactured urgency.</div>
        ) : (
          <>
            {recs.threatIntel.fusion.map((f) => (
              <div key={f.findingId} data-threat-fused className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "flex-start", gap: 10, padding: "10px 16px", borderTop: "1px solid var(--k-line)" }}>
                <div style={{ flex: "1 1 340px", minWidth: 0 }}>
                  <NavLink href={`/cybersecurity/finding/${f.findingId}`} style={{ fontSize: 12.5, color: "var(--k-text)" }}>{f.title}</NavLink>
                  <div style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3 }}>active against you: {f.reasons.join(" · ")}{f.actors.length ? ` · actors: ${f.actors.join(", ")}` : ""}</div>
                  {f.velocity ? <div data-threat-velocity style={{ fontSize: 10.5, color: "var(--k-red)", marginTop: 2, display: "inline-flex", alignItems: "center", gap: 5 }}><Timer size={11} /> {f.velocity.framing}</div> : null}
                </div>
                <span style={{ fontSize: 10, color: "var(--k-amber)", whiteSpace: "nowrap" }}>threat-weight {f.threatWeight}</span>
                <a href={f.news?.sourceUrl} target="_blank" rel="noopener noreferrer" style={{ fontSize: 10, color: "var(--k-blue)" }}>source</a>
              </div>
            ))}
            {recs.threatIntel.predictions.length ? (
              <>
                <div className="px-4 pt-3 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>predicted next moves (anticipated, never confirmed)</div>
                {recs.threatIntel.predictions.map((p) => (
                  <div key={p.id} data-threat-predicted className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10, padding: "8px 16px", borderTop: "1px solid var(--k-line)", fontSize: 11 }}>
                    <span style={{ color: "var(--k-cyan)", minWidth: 80 }}>predicted</span>
                    <span style={{ color: "var(--k-text)", flex: "1 1 240px" }}>{p.title}</span>
                    <span style={{ color: "var(--k-faint)" }}>weight {p.threatWeight}</span>
                  </div>
                ))}
                {recs.threatIntel.preemptiveFix ? (
                  <div className="px-4 py-2 font-mono" data-threat-preemptive style={{ fontSize: 10.5, color: "var(--k-sub)", borderTop: "1px solid var(--k-line)" }}>{recs.threatIntel.preemptiveFix.title}: {recs.threatIntel.preemptiveFix.detail}</div>
                ) : null}
              </>
            ) : null}
          </>
        )}
      </Panel>

      {recs.empty ? (
        <Panel icon={ShieldAlert} title="Nothing to recommend right now">
          <div className="px-4 py-6 font-mono" data-recommendations-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>
            No open findings, coverage gaps, validations or anticipated paths in scope. This is the honest clean state, not a fabricated all-clear. Run a sweep to refresh the grounded picture.
          </div>
        </Panel>
      ) : null}

      <Section
        icon={Wrench}
        title="Remediate now"
        subtitle="The minimum set of fixes that collapses the most attack paths, cheapest-link-first. Each item cites the finding it resolves and the paths it closes."
        items={recs.remediateNow}
        emptyText="No correlated attack path is open, so there is no path-collapsing fix set. Work any open findings in severity order."
        emptyAttr="remediate"
      />

      <Section
        icon={Microscope}
        title="Assess deeper"
        subtitle="Where coverage is dark or stale: install a host agent where Layer 2 is unmeasured, re-sweep where it is stale, or restore a capability reading unavailable. Honest-empty when coverage is complete."
        items={recs.assessDeeper}
        emptyText="Coverage is complete for this scope: no dark Layer 2, no stale sweep, no unavailable capability."
        emptyAttr="assess"
      />

      <Section
        icon={isClient ? Crosshair : Crosshair}
        title="Validate (active, propose-only)"
        subtitle="Argus PROPOSES active validations; the gated engine EXECUTES them. Each shows its gate decision: ALLOWED hands off to the gated engine, DENIED needs an authorization. Nothing runs from this page."
        items={recs.validate}
        emptyText="No active validation is worth proposing right now (nothing reachable, credentialed or chainable is unconfirmed in scope)."
        emptyAttr="validate"
      />

      <Section
        icon={Route}
        title="Anticipate"
        subtitle="Reasoning 2 to 3 steps ahead over the real exposure graph from confirmed footholds. Clearly labelled anticipated, never confirmed: the single cheapest pre-emptive fix, and the one gated validation that would confirm or rule out the next hop. This walks nothing."
        items={recs.anticipate}
        emptyText="No confirmed foothold projects a further pivot right now: there is nothing to anticipate beyond the current findings."
        emptyAttr="anticipate"
      />
    </div>
  );
}
