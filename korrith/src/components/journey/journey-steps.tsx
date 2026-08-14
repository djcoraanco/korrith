import Link from "next/link";
import { ShieldCheck, Compass, ListChecks, Layers, ArrowRight, Globe } from "lucide-react";

import { Panel, toneColor } from "@/components/instrument/instrument";
import { severityColor } from "@/lib/insights";
import { PLAN_LABELS, type PlanTier } from "@/lib/entitlements";
import type { JourneyModel } from "@/lib/journey";
import { completeJourneyAction } from "@/app/(dashboard)/journey/actions";

/*
 * The server-rendered CONTENT of each journey step. This is a PRESENTATION refactor only: every step's
 * content is taken from the existing JourneyModel (buildJourneyModel is unchanged) and preserves the exact
 * honesty properties -- real-findings-primary (never fabricated; unassessed walks to the first assessment;
 * a clean scan reads clean), the honest capability menu (factual, readiness-labelled, no FOMO), and the
 * existing completeJourneyAction for completion. These nodes are rendered server-side (so server-only
 * imports like severityColor stay out of the client bundle) and handed to the client pager shell.
 */

const STEP_TITLES = ["Welcome", "Your plan", "Confirm scope", "First assessment", "What you're missing", "Also available"] as const;

// The Korrith mark, kept in the immersive frame (the sidebar mark is removed on /journey).
function KorrithMark() {
  return (
    <span className="flex items-center justify-center" style={{ width: 46, height: 46 }}>
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img src="/brand/icon-color.png" alt="Korrith" width={46} height={46} className="block dark:hidden" style={{ objectFit: "contain" }} />
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img src="/brand/icon-white.png" alt="" aria-hidden="true" width={46} height={46} className="hidden dark:block" style={{ objectFit: "contain" }} />
    </span>
  );
}

function StepFrame({ children }: { children: React.ReactNode }) {
  return <div style={{ display: "flex", flexDirection: "column", gap: 16, width: "100%" }}>{children}</div>;
}

function WelcomeStep({ model, plan }: { model: JourneyModel | null; plan: PlanTier | null }) {
  const planLabel = model ? model.planLabel : plan ? PLAN_LABELS[plan] : "no plan set";
  return (
    <div style={{ display: "flex", flexDirection: "column", alignItems: "center", textAlign: "center", gap: 14, paddingTop: 24 }}>
      <KorrithMark />
      <div style={{ fontSize: 24, letterSpacing: "0.02em", color: "var(--k-text)", lineHeight: 1.25 }}>
        Welcome into the brain of Korrith
      </div>
      <div className="font-mono" style={{ fontSize: 12, color: "var(--k-blue)", letterSpacing: "0.08em", textTransform: "uppercase" }}>
        powered by Argus
      </div>
      <div className="font-mono" style={{ fontSize: 12, color: "var(--k-sub)" }}>
        {model ? `${model.clientName} · ` : ""}{planLabel}
      </div>
      <div className="font-mono" style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.7, maxWidth: 560 }}>
        Your managed security assessment is set up. A short walkthrough: what your plan includes, your first
        real result, and an honest look at what it finds — and what it does not cover yet.
      </div>
    </div>
  );
}

function PlanIncludesStep({ model, plan }: { model: JourneyModel | null; plan: PlanTier | null }) {
  const planLabel = model ? model.planLabel : plan ? PLAN_LABELS[plan] : "";
  return (
    <StepFrame>
      <Panel icon={Layers} title={`Your ${planLabel} plan includes`}>
        {model && model.included.length ? (
          model.included.map((c, i) => (
            <div key={c.capability} className="flex flex-wrap items-center gap-3 px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
              <span style={{ width: 5, height: 5, borderRadius: 9, background: "var(--k-green)", flexShrink: 0 }} />
              <span style={{ fontSize: 13, color: "var(--k-text)", flex: "1 1 220px" }}>{c.label}</span>
              <span className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)" }}>{c.note}</span>
            </div>
          ))
        ) : (
          <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
            No plan is set yet, so no tier capabilities are listed.
          </div>
        )}
      </Panel>
    </StepFrame>
  );
}

function ScopeStep({ model }: { model: JourneyModel | null }) {
  return (
    <StepFrame>
      <Panel icon={Compass} title="Confirm your scope">
        <div className="px-5 py-4 font-mono" style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.7 }}>
          Your domains and assets define exactly what Korrith assesses. Confirm them first so the assessment
          covers the right surface — nothing outside your declared scope is scanned.
        </div>
        <div className="px-5 py-3" style={{ borderTop: "1px solid var(--k-line)" }}>
          <Link href="/clients" className="font-mono inline-flex items-center gap-2" style={{ fontSize: 12, color: "var(--k-blue)" }}>
            <Globe size={13} /> Manage your scope {model ? "" : ""}<ArrowRight size={12} />
          </Link>
        </div>
      </Panel>
    </StepFrame>
  );
}

function AssessmentStep({ model }: { model: JourneyModel | null }) {
  return (
    <StepFrame>
      <Panel
        icon={ShieldCheck}
        title="Run your first assessment"
        right={model?.scanned ? <span className="font-mono" style={{ fontSize: 10.5, color: "var(--k-green)" }}>assessed</span> : null}
      >
        <div className="px-5 py-4 font-mono" style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.7 }}>
          An outside-in sweep of your external surface — TLS, security headers, DNS, email authentication and
          attack surface — graded honestly. {model?.scanned ? "Your systems have been assessed; your real result is on the next step." : "Once it runs, your real result appears on the next step."}
        </div>
        <div className="px-5 py-3" style={{ borderTop: "1px solid var(--k-line)" }}>
          <Link href="/cybersecurity" className="font-mono inline-flex items-center gap-2" style={{ fontSize: 12, color: "var(--k-blue)" }}>
            <ShieldCheck size={13} /> Open the assessment <ArrowRight size={12} />
          </Link>
        </div>
      </Panel>
    </StepFrame>
  );
}

function FindingsStep({ model }: { model: JourneyModel | null }) {
  return (
    <StepFrame>
      <Panel
        icon={ListChecks}
        title="What your systems are missing"
        right={model?.scanned ? <span className="font-mono" style={{ fontSize: 11, color: model.findingsTotal ? "var(--k-amber)" : "var(--k-faint)" }}>{model.findingsTotal} open</span> : null}
      >
        <div className="px-5 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          Real, grounded findings from your own assessment — not a fabricated list. What is shown is what was
          actually observed on your systems.
        </div>
        {!model || !model.scanned ? (
          <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
            Your systems have not been assessed yet. Run your first assessment to see exactly what is exposed —
            nothing is inferred or invented before then.
          </div>
        ) : model.findings.length === 0 ? (
          <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
            No open findings in your latest assessment. That is a clean result for what was tested, not a
            guarantee of overall safety.
          </div>
        ) : (
          model.findings.map((f, i) => {
            const sev = toneColor(severityColor(f.severity));
            return (
              <Link key={f.id} href={`/cybersecurity/finding/${f.id}`} className="flex flex-wrap items-start gap-3 px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none", display: "flex" }}>
                <span style={{ width: 3, alignSelf: "stretch", background: sev, flexShrink: 0 }} />
                <div style={{ flex: "2 1 280px", minWidth: 0 }}>
                  <div style={{ fontSize: 14, color: "var(--k-text)", lineHeight: 1.35 }}>{f.title}</div>
                  {f.recommendation ? (
                    <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", marginTop: 3, lineHeight: 1.5 }}>{f.recommendation}</div>
                  ) : null}
                  <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3 }}>{f.severity} · view detail</div>
                </div>
              </Link>
            );
          })
        )}
      </Panel>
    </StepFrame>
  );
}

function CapabilitiesStep({ model, review }: { model: JourneyModel | null; review: boolean }) {
  return (
    <StepFrame>
      {model && model.upsell.length ? (
        <Panel icon={Layers} title="Also available from Korrith">
          <div className="px-5 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
            Capabilities beyond your current plan, presented as factual options. Each shows the tier it is
            included at and its honest status — a capability still activating is labelled as such, never
            offered as if it ships today.
          </div>
          {model.upsell.map((u, i) => (
            <div key={u.capability} className="flex flex-wrap items-center gap-3 px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
              <Layers size={14} color="var(--k-faint)" style={{ flexShrink: 0 }} />
              <span style={{ fontSize: 13, color: "var(--k-text)", flex: "1 1 240px" }}>{u.label}</span>
              <span className="font-mono" style={{ fontSize: 10.5, color: "var(--k-sub)" }}>included at {u.tierLabel}</span>
              <span className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)" }}>· {u.note}</span>
            </div>
          ))}
          <div className="px-5 py-3" style={{ borderTop: "1px solid var(--k-line)" }}>
            <Link href="/upgrade" className="font-mono inline-flex items-center gap-2" style={{ fontSize: 11, color: "var(--k-blue)" }}>
              See the full plan comparison <ArrowRight size={12} />
            </Link>
          </div>
        </Panel>
      ) : (
        <Panel icon={Layers} title="Also available from Korrith">
          <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
            Your plan already includes the full capability set. See the plan comparison any time from the
            Upgrade menu.
          </div>
        </Panel>
      )}

      {/* Completion: the EXISTING action (records onboardedAt only when the real gate fired). Inert in review
          mode -- the estate closes the review and is never onboarded/gated. */}
      <div className="flex justify-end">
        {review ? (
          <Link href="/dashboard" className="font-mono inline-flex items-center gap-2" style={{ fontSize: 12, color: "var(--k-sub)", border: "1px solid var(--k-line)", padding: "8px 16px" }}>
            Close review
          </Link>
        ) : (
          <form action={completeJourneyAction}>
            <button type="submit" className="font-mono inline-flex items-center gap-2" style={{ fontSize: 12, color: "var(--k-text)", border: "1px solid var(--k-blue)", background: "var(--k-panel-hi)", padding: "8px 16px", cursor: "pointer" }}>
              Enter Korrith <ArrowRight size={13} />
            </button>
          </form>
        )}
      </div>
    </StepFrame>
  );
}

export type JourneyStep = { id: string; title: string; node: React.ReactNode };

// Map the existing model content onto the six paged steps, in order. Content is unchanged; only the
// presentation (one step per screen) differs.
export function journeySteps(model: JourneyModel | null, review: boolean, plan: PlanTier | null): JourneyStep[] {
  return [
    { id: "welcome", title: STEP_TITLES[0], node: <WelcomeStep model={model} plan={plan} /> },
    { id: "plan", title: STEP_TITLES[1], node: <PlanIncludesStep model={model} plan={plan} /> },
    { id: "scope", title: STEP_TITLES[2], node: <ScopeStep model={model} /> },
    { id: "assessment", title: STEP_TITLES[3], node: <AssessmentStep model={model} /> },
    { id: "findings", title: STEP_TITLES[4], node: <FindingsStep model={model} /> },
    { id: "capabilities", title: STEP_TITLES[5], node: <CapabilitiesStep model={model} review={review} /> },
  ];
}
