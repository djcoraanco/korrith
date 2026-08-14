import { Layers, Check } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import {
  PLAN_TIERS,
  PLAN_LABELS,
  PLAN_ENTITLEMENTS,
  CAPABILITY_LABELS,
  CAPABILITY_READINESS,
  READINESS_NOTE,
  tierRank,
  type PlanTier,
} from "@/lib/entitlements";

/*
 * The honest plan comparison behind the Upgrade affordance. Everything here is computed from the single
 * entitlement source of truth (PLAN_ENTITLEMENTS + the readiness map): what each tier genuinely includes,
 * with each capability's truthful status. It is a door, not a push — no FOMO, no fear, no fake scarcity, and
 * no capability is presented as ready when it is still activating. A tier already at or below the current
 * plan is marked "included"; the reader chooses whether to move up.
 */
export function UpgradeComparison({ currentPlan }: { currentPlan: PlanTier | null }) {
  const currentRank = currentPlan ? tierRank(currentPlan) : -1;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18, maxWidth: 900, margin: "0 auto", width: "100%" }}>
      <Panel icon={Layers} title="Korrith plans">
        <div className="px-5 py-4 font-mono" style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.7 }}>
          {currentPlan ? (
            <>Your current plan is <span style={{ color: "var(--k-text)" }}>{PLAN_LABELS[currentPlan]}</span>. Each tier below lists exactly what it includes, with the honest status of every capability. Move up whenever it fits — there is no pressure here.</>
          ) : (
            <>Every tier and exactly what it includes, with the honest status of each capability. Assessment and assurance under service terms — not a guarantee, warranty, or certification.</>
          )}
        </div>
      </Panel>

      {PLAN_TIERS.map((tier) => {
        const isCurrent = currentPlan === tier;
        const included = tierRank(tier) <= currentRank;
        return (
          <Panel
            key={tier}
            icon={Layers}
            title={PLAN_LABELS[tier]}
            right={
              isCurrent ? (
                <span className="font-mono" style={{ fontSize: 10.5, color: "var(--k-green)", border: "1px solid var(--k-line)", padding: "3px 9px" }}>your plan</span>
              ) : included ? (
                <span className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", border: "1px solid var(--k-line)", padding: "3px 9px" }}>included</span>
              ) : null
            }
          >
            {PLAN_ENTITLEMENTS[tier].map((cap, i) => (
              <div key={cap} className="flex flex-wrap items-center gap-3 px-5 py-2.5" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
                <Check size={13} color="var(--k-faint)" style={{ flexShrink: 0 }} />
                <span style={{ fontSize: 13, color: "var(--k-text)", flex: "1 1 240px" }}>{CAPABILITY_LABELS[cap]}</span>
                <span className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)" }}>{READINESS_NOTE[CAPABILITY_READINESS[cap]]}</span>
              </div>
            ))}
          </Panel>
        );
      })}

      <Panel icon={Layers} title="Dev-Assistant add-on">
        <div className="px-5 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.6 }}>
          An optional add-on, available on any tier, independent of the plan ladder. {READINESS_NOTE[CAPABILITY_READINESS["dev-assistant"]]}.
        </div>
      </Panel>
    </div>
  );
}
