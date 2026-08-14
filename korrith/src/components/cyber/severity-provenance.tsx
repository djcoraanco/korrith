import type { Severity } from "@prisma/client";

import type { EffectiveSeverity } from "@/lib/argus/evidence-invariant";
import { severityProvenance } from "@/lib/argus/severity-provenance";

/*
 * The severity-provenance line (surface). Compact + faint on list rows; fuller on the finding detail. Renders
 * nothing when there is nothing to tell (a non-severe finding its tier does not cap). Reads the Stage-1
 * EffectiveSeverity verbatim; changes no state and moves no score.
 */
export function SeverityProvenanceLine({ raw, eff, full = false, hasAdvisory = false }: { raw: Severity; eff: EffectiveSeverity; full?: boolean; hasAdvisory?: boolean }) {
  const text = severityProvenance(raw, eff, { full, hasAdvisory });
  if (!text) return null;
  return (
    <div className="font-mono" style={{ fontSize: full ? 11 : 10, color: "var(--k-faint)", marginTop: 2, lineHeight: 1.5 }}>
      {text}
    </div>
  );
}
