import type { ActiveScope } from "@/lib/profile";
import { backupVerifyState, type BackupVerifyStateInfo } from "@/lib/agents/backup-verify";
import { readExfilExposure } from "@/lib/agents/ransomware-posture";

/*
 * X2 -- VALIDATED-RECOVERY FOR RANSOMWARE. A per-recovery-path proof lens: it does not merely check that a
 * backup exists, it reports whether the recovery PATH actually restores, per asset, with an honest three-state
 * (proven-recoverable / failed / could-not-run). It DEEPENS backup-verify (which already restores the off-box
 * DB backup into a disposable scratch DB and returns a real three-state) + the ransomware-posture exfil signal;
 * it re-implements no restore-test and rebuilds nothing. Read-only; zero migration; moves no posture score.
 *
 * THE SHARP HONESTY CRUX (X2 touches a LIVE, open backup gap): the state must reflect the REAL degraded state.
 *   - COULD-NOT-RUN != FAILED. could-not-run = the restore-test could not EXECUTE (no fresh off-box backup, or
 *     the scratch DB could not provision) -> honest-UNVERIFIED ("we could not verify"). failed = the restore-
 *     test RAN and the data came back broken -> a real negative ("we verified and it is broken"). These are
 *     DIFFERENT claims and never collapse. Korrith's OWN current DB path is could-not-run (the live gap), NOT
 *     failed -- reflected truthfully because it composes backupVerifyState directly.
 *   - NEVER A FABRICATED RECOVERABLE. proven-recoverable REQUIRES a restore-test that actually RAN and verified
 *     the data intact: the RecoveryPathState union types it with a mandatory verifiedAt + integrityRef, and the
 *     sole constructor returns it ONLY in the (status verified AND integrity ok) branch. A path with no
 *     successful restore-test is STRUCTURALLY INCAPABLE of reading proven-recoverable.
 *
 * REAL PATHS TODAY: only the DATABASE path has a genuine restore-test (backup-verify). Application source,
 * config/secrets and the DB encryption key have NO restore-test producer -> they read honest-unavailable ("no
 * restore-test wired"), a distinct claim from could-not-run (which means a test was expected but produced no
 * verdict). This shows the full recovery-completeness picture including the gaps, never a fabricated recoverable.
 *
 * SCOPE: the backup/restore producer is ESTATE-scoped (the estate's own off-box DB). A CLIENT scope has no
 * per-client backup/restore producer, so every path reads honest-unavailable for it -- never a fabricated
 * per-client recoverable.
 */

// The recoverable assets. Only "database" is grounded today (backup-verify restore-test); the rest have no
// restore-test producer and read honest-unavailable until one is wired.
export const RECOVERY_ASSETS = ["database", "application-source", "config-and-secrets", "encryption-key"] as const;
export type RecoveryAsset = (typeof RECOVERY_ASSETS)[number];

// The honest per-path state. The union makes a FABRICATED RECOVERABLE UNREPRESENTABLE:
//   - "proven-recoverable" REQUIRES verifiedAt + integrityRef (a reference to a real successful restore-test);
//   - "failed" is a real negative (the restore RAN and the data came back broken), carrying its verifiedAt;
//   - "could-not-run" is honest-UNVERIFIED (a restore-test was expected but produced no verdict -- the live gap);
//   - "unavailable" is no restore-test producer wired for this asset (distinct from could-not-run).
// There is no field on could-not-run / unavailable that can express "proven-recoverable".
export type RecoveryPathState =
  | { state: "proven-recoverable"; verifiedAt: Date; restoreDurationMs: number | null; integrityRef: string }
  | { state: "failed"; verifiedAt: Date; reason: string }
  | { state: "could-not-run"; reason: string }
  | { state: "unavailable"; reason: string };

export type RecoveryPath = { asset: RecoveryAsset; label: string; state: RecoveryPathState };

// The overall recovery posture, derived conservatively from the paths (never rounded up):
//   - "at-risk": a real FAILED restore exists (verified broken);
//   - "proven-recoverable": the database path is proven and nothing failed;
//   - "unproven": the database path is could-not-run / never-run / unavailable (the honest default -- and
//     Korrith's OWN current state, reflecting the live backup gap).
export type RecoveryPosture = "at-risk" | "proven-recoverable" | "unproven";

export type ValidatedRecovery = {
  scope: "estate" | "client";
  scopeLabel: string;
  paths: RecoveryPath[];
  overall: RecoveryPosture;
  // The ransomware exfil context (composed read-only from the exposure graph): exposed data stores + a
  // reachable path are the exfil target that UNVERIFIED recovery would leave you unable to recover from.
  ransomwareContext: { exposedDataStores: number; exfilPathReachable: boolean; note: string };
  // A plain-language honest summary of the recovery state (never a fabricated "recovery fine").
  note: string;
};

const noRestoreTest = (asset: string): RecoveryPathState => ({ state: "unavailable", reason: `no restore-test producer is wired for ${asset}; its recoverability is honest-unavailable (never a fabricated recoverable) until a restore-test is connected` });

// The database recovery path from the REAL backup-verify restore-test state. This is the SOLE constructor of a
// proven-recoverable path: it returns proven-recoverable ONLY when a restore-test actually ran AND verified the
// data intact (status "verified" AND integrityOk). Every other case is failed / could-not-run -- never proven.
function databaseRecoveryPath(bv: BackupVerifyStateInfo | null): RecoveryPathState {
  if (bv == null) {
    return { state: "could-not-run", reason: "no off-box restore-test has run yet, so recovery is UNVERIFIED (never a fabricated recoverable)" };
  }
  if (bv.status === "verified" && bv.integrityOk) {
    const age = bv.ageHours != null ? ` (off-box backup age ${Math.round(bv.ageHours)}h)` : "";
    return { state: "proven-recoverable", verifiedAt: bv.verifiedAt, restoreDurationMs: bv.restoreDurationMs, integrityRef: `restore-test on ${bv.verifiedAt.toISOString()} restored the off-box backup into a disposable scratch database and passed integrity${age}` };
  }
  if (bv.status === "failed") {
    return { state: "failed", verifiedAt: bv.verifiedAt, reason: "the restore-test RAN and the off-box backup did not come back intact -- a real negative result (verified broken), not merely unverified" };
  }
  // status "unavailable": the restore-test could not run. Distinguish a backup-seen-but-could-not-execute (the
  // live gap: a backup exists but the scratch DB could not provision) from could-not-look (no fresh backup /
  // store unreachable). BOTH are could-not-run (UNVERIFIED), never failed, never proven-recoverable.
  const reason = bv.couldNotRun
    ? "a real off-box backup was found but the restore-test could not execute (e.g. the disposable scratch database could not provision), so recovery is UNVERIFIED -- honest could-not-run, not a FAILED result and not a fabricated recoverable"
    : "the restore-test could not run (no fresh off-box backup was found, or the backup store could not be reached), so recovery is UNVERIFIED -- honest could-not-run, never a fabricated recoverable";
  return { state: "could-not-run", reason };
}

const ASSET_LABEL: Record<RecoveryAsset, string> = {
  database: "Database (off-box backup restore-test)",
  "application-source": "Application source",
  "config-and-secrets": "Configuration and secrets",
  "encryption-key": "Database encryption key",
};

// The validated-recovery posture for a scope. ESTATE grounds the database path from the real backup-verify
// restore-test (proven-recoverable ONLY on a real successful test); the non-DB paths read honest-unavailable
// (no restore-test producer). A CLIENT scope reads honest-unavailable across the board (the backup/restore
// producer is estate-scoped; nothing is attributed to a client). Read-only; no score.
export async function validatedRecoveryForScope(orgId: string, scope: ActiveScope): Promise<ValidatedRecovery> {
  const isEstate = scope.kind === "estate";
  const scopeLabel = isEstate ? "estate" : scope.clientName;

  // The database path: grounded on the estate from backup-verify; honest-unavailable for a client (the
  // backup/restore producer is the estate's own -- never attributed per-client).
  const dbState: RecoveryPathState = isEstate
    ? databaseRecoveryPath(await backupVerifyState(orgId))
    : { state: "unavailable", reason: "the backup / restore-test producer is estate-scoped (the operator's own off-box database); no per-client backup/restore is wired, so this client's recovery is honest-unavailable (never a fabricated per-client recoverable)" };

  const paths: RecoveryPath[] = [
    { asset: "database", label: ASSET_LABEL.database, state: dbState },
    { asset: "application-source", label: ASSET_LABEL["application-source"], state: noRestoreTest("application source") },
    { asset: "config-and-secrets", label: ASSET_LABEL["config-and-secrets"], state: noRestoreTest("configuration and secrets") },
    { asset: "encryption-key", label: ASSET_LABEL["encryption-key"], state: noRestoreTest("the database encryption key") },
  ];

  // Overall posture, conservatively (never rounded up): a real failure is at-risk; a proven DB path with no
  // failure is proven-recoverable; anything else (could-not-run / unavailable) is UNPROVEN -- the honest state.
  let overall: RecoveryPosture;
  if (paths.some((p) => p.state.state === "failed")) overall = "at-risk";
  else if (dbState.state === "proven-recoverable") overall = "proven-recoverable";
  else overall = "unproven";

  // The ransomware exfil context, composed READ-ONLY from the exposure graph (no posture run, no record).
  const exfil = await readExfilExposure(orgId, scope);
  const ransomwareContext = {
    exposedDataStores: exfil.dataStores,
    exfilPathReachable: exfil.reachablePath,
    note: exfil.exposed
      ? `${exfil.dataStores} reachable data store(s) are exposed${exfil.reachablePath ? " with a reachable ingress/egress path" : ""} -- the exfil target that UNVERIFIED recovery would leave you unable to recover from after an encryption/extortion event`
      : "no reachable exposed data store is grounded in the exposure graph (honest-empty), so no exfil target is asserted",
  };

  const note = overall === "proven-recoverable"
    ? "The database recovery path is proven-recoverable by a real restore-test; other asset paths are honest-unavailable until a restore-test is wired. This is a per-path recovery-proof lens, not a blanket assurance."
    : overall === "at-risk"
      ? "A recovery path FAILED a real restore-test (verified broken) -- recovery is at risk. This is the real negative result, not a fabricated state."
      : "Recovery is UNPROVEN: the restore-test could not run (or has not run), so recoverability is not verified. This reflects the real state honestly -- it is NOT a fabricated 'recovery fine'.";

  return { scope: isEstate ? "estate" : "client", scopeLabel, paths, overall, ransomwareContext, note };
}

// The scannable channel copy of the recovery posture, for the anti-overpromise framing guard (mirrors the
// Trust Center's framingTextOf). Recovery claims are relying-party-sensitive -- a buyer or insurer could rely
// on a "recoverable" claim -- so the copy must never overpromise ("ransomware-proof", "fully recoverable",
// "your data is safe"); it states recovery is proven PER PATH only where a restore-test passed. Joins the
// note, the ransomware-context note, and each path's label + its state's reason / integrity reference.
export function validatedRecoveryFramingText(recovery: ValidatedRecovery): string {
  const parts: string[] = [recovery.note, recovery.ransomwareContext.note];
  for (const p of recovery.paths) {
    parts.push(p.label);
    parts.push(p.state.state === "proven-recoverable" ? p.state.integrityRef : p.state.reason);
  }
  return parts.join("\n");
}
