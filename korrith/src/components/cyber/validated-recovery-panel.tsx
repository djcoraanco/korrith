import { DatabaseBackup } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import type { ValidatedRecovery, RecoveryPath, RecoveryPosture } from "@/lib/agents/validated-recovery";

/*
 * X2 -- VALIDATED-RECOVERY, a Layer 2 panel. It reports whether each recovery PATH actually restores, per
 * asset, with an honest three-state that must NEVER blur:
 *   - proven-recoverable (a restore-test ran AND verified the data intact) -- the ONLY positive state, and it
 *     shows WHEN it was last proven. A proof gone stale reads AGING (amber), not indefinitely "recoverable".
 *   - failed (the restore RAN and the data came back broken) -- a clear NEGATIVE ("verified broken"), red.
 *   - could-not-run (the restore-test could not EXECUTE) -- a DISTINCT honest "we could not verify" (amber,
 *     dashed), styled neither as a pass nor as broken. This is Korrith's OWN current DB state (the live gap).
 *   - unavailable (no restore-test producer wired for this asset) -- faint dashed, distinct from could-not-run.
 * It reflects the REAL degraded state truthfully (no fabricated "recovery fine") and moves no posture score.
 */

const mono = "font-mono";

// A proven proof older than this reads AGING (amber), not a fresh green -- recovery is only as proven as its
// last successful restore-test. The restore-test runs ~daily, so a week without a pass is visibly stale.
const RECOVERY_PROOF_STALE_DAYS = 7;

const OVERALL_TONE: Record<RecoveryPosture, string> = {
  "proven-recoverable": "var(--k-green)",
  "at-risk": "var(--k-red)",
  unproven: "var(--k-amber)",
};
const OVERALL_LABEL: Record<RecoveryPosture, string> = {
  "proven-recoverable": "proven-recoverable",
  "at-risk": "at risk — a path failed",
  unproven: "unproven — could not verify",
};

function fmtDate(d: Date): string {
  return new Date(d).toISOString().slice(0, 10);
}

// One recovery-path row. Each state renders visually + semantically DISTINCT (proven!=could-not-run!=failed).
function RecoveryPathRow({ path }: { path: RecoveryPath }) {
  const s = path.state;

  if (s.state === "proven-recoverable") {
    const ageDays = (Date.now() - new Date(s.verifiedAt).getTime()) / 86_400_000;
    const aging = ageDays >= RECOVERY_PROOF_STALE_DAYS;
    const tone = aging ? "var(--k-amber)" : "var(--k-green)";
    return (
      <div className={`${mono} px-5 py-2.5`} data-recovery-path data-asset={path.asset} data-recovery-state="proven-recoverable" data-aging={aging ? "true" : "false"} style={{ borderTop: "1px solid var(--k-line)", borderLeft: `3px solid ${tone}` }}>
        <div className="flex flex-wrap items-baseline gap-3">
          <span style={{ fontSize: 11, color: "var(--k-sub)", flex: "1 1 220px" }}>{path.label}</span>
          <span style={{ fontSize: 11, color: tone }}>{aging ? "✓ proven — but AGING" : "✓ proven-recoverable"}</span>
        </div>
        <div style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3, lineHeight: 1.6 }}>
          {aging ? `Last proven ${fmtDate(s.verifiedAt)} — the proof is stale (over ${RECOVERY_PROOF_STALE_DAYS} days); recovery is not asserted current until a fresh restore-test passes. ` : `Last proven ${fmtDate(s.verifiedAt)}. `}
          {s.integrityRef}
        </div>
      </div>
    );
  }

  if (s.state === "failed") {
    return (
      <div className={`${mono} px-5 py-2.5`} data-recovery-path data-asset={path.asset} data-recovery-state="failed" style={{ borderTop: "1px solid var(--k-line)", borderLeft: "3px solid var(--k-red)" }}>
        <div className="flex flex-wrap items-baseline gap-3">
          <span style={{ fontSize: 11, color: "var(--k-sub)", flex: "1 1 220px" }}>{path.label}</span>
          <span style={{ fontSize: 11, color: "var(--k-red)" }}>✗ FAILED — verified broken</span>
        </div>
        <div style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3, lineHeight: 1.6 }}>{s.reason} (last tested {fmtDate(s.verifiedAt)})</div>
      </div>
    );
  }

  if (s.state === "could-not-run") {
    // DISTINCT from failed (not broken) and from proven (not a pass): an honest "we could not verify".
    return (
      <div className={`${mono} px-5 py-2.5`} data-recovery-path data-asset={path.asset} data-recovery-state="could-not-run" style={{ borderTop: "1px solid var(--k-line)", borderLeft: "3px dashed var(--k-amber)" }}>
        <div className="flex flex-wrap items-baseline gap-3">
          <span style={{ fontSize: 11, color: "var(--k-sub)", flex: "1 1 220px" }}>{path.label}</span>
          <span style={{ fontSize: 10.5, color: "var(--k-amber)", fontStyle: "italic" }}>could not verify</span>
        </div>
        <div style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3, lineHeight: 1.6 }}>{s.reason}</div>
      </div>
    );
  }

  // unavailable: no restore-test producer wired for this asset (distinct from could-not-run).
  return (
    <div className={`${mono} px-5 py-2.5`} data-recovery-path data-asset={path.asset} data-recovery-state="unavailable" style={{ borderTop: "1px solid var(--k-line)", borderLeft: "3px dashed var(--k-faint)" }}>
      <div className="flex flex-wrap items-baseline gap-3">
        <span style={{ fontSize: 11, color: "var(--k-faint)", flex: "1 1 220px" }}>{path.label}</span>
        <span style={{ fontSize: 10.5, color: "var(--k-faint)", fontStyle: "italic" }}>no restore-test wired</span>
      </div>
      <div style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3, lineHeight: 1.6 }}>{s.reason}</div>
    </div>
  );
}

export function ValidatedRecoveryPanel({ recovery }: { recovery: ValidatedRecovery }) {
  return (
    <Panel
      icon={DatabaseBackup}
      title={`Validated recovery${recovery.scope === "client" ? ` · ${recovery.scopeLabel}` : ""}`}
      right={<span data-recovery-overall={recovery.overall} className={mono} style={{ fontSize: 11, color: OVERALL_TONE[recovery.overall] }}>{OVERALL_LABEL[recovery.overall]}</span>}
    >
      <div className={`${mono} px-5 py-3`} style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.7 }} data-recovery data-scope={recovery.scope}>
        Whether each recovery PATH actually restores — a per-path restore-PROOF, not a backup-exists check.
        <span style={{ color: "var(--k-green)" }}> proven-recoverable</span> (a restore-test ran and verified the data intact — the only positive, and it shows when it was last proven) vs
        <span style={{ color: "var(--k-red)" }}> failed</span> (the restore ran and the data came back broken) vs
        <span style={{ color: "var(--k-amber)" }}> could not verify</span> (the restore-test could not execute — a distinct honest state, never styled as a pass or as broken). Composes the backup-verify restore-test + the ransomware exfil context. Recovery is proven per path where a restore-test passed, not a blanket assurance. It moves no posture score.
      </div>

      {recovery.paths.map((p) => <RecoveryPathRow key={p.asset} path={p} />)}

      {/* The ransomware exfil context: the exposed data an UNVERIFIED recovery would leave you unable to recover from. */}
      <div className={`${mono} px-5 py-2`} style={{ fontSize: 9.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }} data-recovery-ransomware>
        <span style={{ color: recovery.ransomwareContext.exposedDataStores > 0 ? "var(--k-amber)" : "var(--k-faint)" }}>{recovery.ransomwareContext.exposedDataStores} exposed data store(s)</span> · {recovery.ransomwareContext.note}
      </div>

      {/* The honest overall note (never a fabricated "recovery fine"). */}
      <div className={`${mono} px-5 py-2`} style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }} data-recovery-note>
        {recovery.note}
      </div>
    </Panel>
  );
}
