import { Layers } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import { PLAN_LABELS, type EntitlementResult } from "@/lib/entitlements";

/*
 * The graceful entitlement gate: a single, honest surface for the plan-boundary states.
 *
 *  - entitled / ungated -> render the real capability (the children) unchanged. The owner/estate is ungated,
 *    so it always falls through here and never sees a gate.
 *  - not-entitled / subscription-inactive -> a clean, FACTUAL affordance stating where the capability is
 *    available. Never a broken/blank/500 page.
 *
 * Honesty is load-bearing here: this is a plain statement of availability, NOT a pressure device. There is
 * no fear framing ("you're exposed"), no fake padlock-as-pressure (the icon is a neutral tier glyph, never a
 * lock), no alarm colour (faint/sub tones, never red/amber), and -- this stage -- no Upgrade button. It
 * states a fact and stops.
 *
 * It deliberately does NOT render the honest-unavailable ("producer not wired yet") state: that is a
 * separate concern each producer owns. "Not in your plan" and "not built yet" are different truths and are
 * never conflated -- a not-entitled capability short-circuits to this affordance before availability is ever
 * considered.
 */
export function EntitlementGate({
  state,
  capabilityLabel,
  children,
}: {
  state: EntitlementResult;
  capabilityLabel: string;
  children: React.ReactNode;
}) {
  if (state.state === "entitled" || state.state === "ungated") return <>{children}</>;

  const { body, chip } = notice(state, capabilityLabel);
  return (
    <Panel
      icon={Layers}
      title={capabilityLabel}
      right={
        chip ? (
          <span
            className="font-mono"
            style={{ fontSize: 10.5, color: "var(--k-sub)", border: "1px solid var(--k-line)", padding: "3px 9px" }}
          >
            {chip}
          </span>
        ) : null
      }
    >
      <div
        className="px-5 py-6 text-center font-mono"
        style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}
      >
        {body}
      </div>
    </Panel>
  );
}

// The factual affordance copy for each plan-boundary state. Plain availability, no pressure.
function notice(
  state: Exclude<EntitlementResult, { state: "entitled" } | { state: "ungated" }>,
  capabilityLabel: string
): { body: string; chip: string | null } {
  if (state.state === "subscription-inactive") {
    return {
      body: `${capabilityLabel} is included in your ${PLAN_LABELS[state.plan]} plan. Activate the subscription to use it.`,
      chip: PLAN_LABELS[state.plan],
    };
  }
  // not-entitled
  if (state.reason === "add-on") {
    return {
      body: `${capabilityLabel} is available as the Dev-Assistant add-on.`,
      chip: "Add-on",
    };
  }
  const tier = state.availableOn[0];
  const more = state.availableOn.length > 1 ? " and above" : "";
  const at = tier ? `Available on the ${PLAN_LABELS[tier]} plan${more}.` : "Available on a higher plan.";
  return {
    body: `${at} Your current plan does not include ${capabilityLabel}.`,
    chip: tier ? `${PLAN_LABELS[tier]}${more ? "+" : ""}` : null,
  };
}
