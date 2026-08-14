"use client";

import * as React from "react";
import Link from "next/link";
import { ArrowLeft, ArrowRight, Eye } from "lucide-react";

import { PLAN_TIERS, PLAN_LABELS, type PlanTier } from "@/lib/entitlements";
import type { JourneyStep } from "@/components/journey/journey-steps";

/*
 * The immersive paged shell (PRESENTATION only). A thin client pager: it owns the current-step state,
 * Next/Back (click + keyboard), the progress indicator, and -- in estate review mode -- the persistent
 * banner + tier switcher. It renders SERVER-rendered step nodes (built from the untouched JourneyModel), so
 * no server-only code enters the client bundle. Back never loses state: the nodes are static content derived
 * from the stable model, and the step index is the only state.
 *
 * entitlements.ts (PLAN_TIERS/PLAN_LABELS) is a pure module (no server imports), safe in the client bundle.
 */
export function JourneyWalkthrough({
  steps,
  review,
  plan,
  initialStep,
}: {
  steps: JourneyStep[];
  review: boolean;
  plan: PlanTier | null;
  initialStep: number;
}) {
  const last = steps.length - 1;
  const [current, setCurrent] = React.useState(() => Math.min(Math.max(initialStep, 0), last));

  const goNext = React.useCallback(() => setCurrent((c) => Math.min(c + 1, last)), [last]);
  const goBack = React.useCallback(() => setCurrent((c) => Math.max(c - 1, 0)), []);

  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement | null;
      // Do not hijack arrow keys while typing in an input/textarea/contenteditable.
      if (el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.isContentEditable)) return;
      if (e.key === "ArrowRight" && current < last) { e.preventDefault(); goNext(); }
      else if (e.key === "ArrowLeft" && current > 0) { e.preventDefault(); goBack(); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [current, last, goNext, goBack]);

  return (
    <div style={{ flex: 1, display: "flex", flexDirection: "column", minHeight: 0, maxWidth: 940, width: "100%", margin: "0 auto", gap: 16 }}>
      {/* Estate review mode: banner + tier switcher stay VISIBLE on every step so the owner can switch tier
          and page through to inspect each plan. Records nothing, never gates. */}
      {review ? (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <div className="flex items-center gap-3 px-4 py-2.5 font-mono" style={{ fontSize: 11, color: "var(--k-sub)", border: "1px solid var(--k-line)", background: "var(--k-panel)", lineHeight: 1.6 }}>
            <Eye size={14} color="var(--k-blue)" style={{ flexShrink: 0 }} />
            <span>Estate review mode. This is how a client on the selected plan first sees Korrith. No client is affected and nothing is recorded; switch the tier to inspect each plan at any step.</span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {PLAN_TIERS.map((t) => {
              const active = t === plan;
              return (
                <Link
                  key={t}
                  href={`/journey?plan=${t}&step=${current}`}
                  className="font-mono"
                  style={{
                    fontSize: 10.5,
                    padding: "4px 10px",
                    border: `1px solid ${active ? "var(--k-blue)" : "var(--k-line)"}`,
                    color: active ? "var(--k-text)" : "var(--k-sub)",
                    background: active ? "var(--k-panel-hi)" : "transparent",
                  }}
                >
                  {PLAN_LABELS[t]}
                </Link>
              );
            })}
          </div>
        </div>
      ) : null}

      {/* Progress indicator */}
      <div className="flex items-center gap-3">
        <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>
          Step {current + 1} of {steps.length}
        </span>
        <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>· {steps[current].title}</span>
        <div className="flex items-center gap-1.5" style={{ marginLeft: "auto" }} aria-hidden="true">
          {steps.map((s, i) => (
            <span key={s.id} style={{ width: i === current ? 16 : 6, height: 6, borderRadius: 6, background: i <= current ? "var(--k-blue)" : "var(--k-line)", transition: "width .15s" }} />
          ))}
        </div>
      </div>

      {/* Current step content (server-rendered node) */}
      <div style={{ flex: 1, minHeight: 0, overflowY: "auto", display: "flex", flexDirection: "column", justifyContent: "flex-start", paddingTop: 4 }}>
        {steps[current].node}
      </div>

      {/* Next / Back controls (click + keyboard). On the final step, the step's own completion control is the
          way onward, so no Next is shown. */}
      <div className="flex items-center justify-between" style={{ borderTop: "1px solid var(--k-line)", paddingTop: 12 }}>
        <button
          type="button"
          onClick={goBack}
          disabled={current === 0}
          className="font-mono inline-flex items-center gap-2"
          style={{ fontSize: 12, color: current === 0 ? "var(--k-faint)" : "var(--k-sub)", border: "1px solid var(--k-line)", padding: "7px 14px", background: "transparent", cursor: current === 0 ? "not-allowed" : "pointer", opacity: current === 0 ? 0.5 : 1 }}
          aria-label="Previous step"
        >
          <ArrowLeft size={13} /> Back
        </button>
        {current < last ? (
          <button
            type="button"
            onClick={goNext}
            className="font-mono inline-flex items-center gap-2"
            style={{ fontSize: 12, color: "var(--k-text)", border: "1px solid var(--k-blue)", padding: "7px 14px", background: "var(--k-panel-hi)", cursor: "pointer" }}
            aria-label="Next step"
          >
            Next <ArrowRight size={13} />
          </button>
        ) : (
          <span aria-hidden="true" />
        )}
      </div>
    </div>
  );
}
