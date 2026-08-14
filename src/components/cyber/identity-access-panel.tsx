import { KeyRound } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import type { IdentityStateInfo } from "@/lib/agents/identity-access";

/*
 * Identity and access posture (identity-access), a Layer 2 panel shared by both
 * profiles. The estate sees its real, PII-free readout (privileged-account count and
 * roles, MFA posture, new-admin status, FIM state); a client sees the honest roadmap
 * framing, because identity data is host-internal and lights up only when the client
 * host agent connects. No fabrication and no end-user PII: every value is a count, a
 * role or a state, never an account.
 */

const faint = { fontSize: 11, color: "var(--k-faint)" } as const;
const mono = "font-mono";

function Row({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return (
    <div className="flex flex-wrap items-baseline gap-2 px-5 py-2.5" style={{ borderTop: "1px solid var(--k-line)" }}>
      <span className={mono} style={{ fontSize: 11, color: "var(--k-sub)", flex: "1 1 200px" }}>{label}</span>
      <span className={mono} style={{ fontSize: 12, color: tone ?? "var(--k-text)" }}>{value}</span>
    </div>
  );
}

export function IdentityAccessPanel({ state, roadmap }: { state?: IdentityStateInfo | null; roadmap?: boolean }) {
  // Client profile: host-internal data, honest roadmap framing, no estate data.
  if (roadmap) {
    return (
      <Panel icon={KeyRound} title="Identity and access posture">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          identity and access data is internal to the host, so privileged-account inventory, MFA posture, new-admin detection and file-integrity indicators need the installable client-host agent, which is on the roadmap. once that host connects, this lights up live for this client automatically. no identity posture is asserted until then.
        </div>
      </Panel>
    );
  }

  // Estate, never run yet.
  if (!state) {
    return (
      <Panel icon={KeyRound} title="Identity and access posture">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          ready on the estate. the next sweep assesses the estate&apos;s own auth store: privileged-account inventory, MFA posture, new-admin detection and file-integrity indicators. privileged accounts are reported at role and count level; end-user accounts only in aggregate.
        </div>
      </Panel>
    );
  }

  // Estate, store could not be read: honest unavailable, never a clean bill.
  if (state.status === "unavailable") {
    return (
      <Panel icon={KeyRound} title="Identity and access posture">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-amber)", lineHeight: 1.6 }}>
          identity and access posture unavailable: the auth store could not be read, so no posture is asserted and no clean bill is implied.
        </div>
      </Panel>
    );
  }

  const roles = state.privilegedRoles.length
    ? state.privilegedRoles.map((r) => `${r.count} ${r.role}`).join(", ")
    : "none resolved";
  const mfaText = state.mfaEnforced ? "enforced for privileged accounts" : state.mfaSupported ? "NOT enforced for privileged accounts" : "not enforced (auth store does not track MFA)";
  const mfaTone = state.mfaEnforced ? "var(--k-green)" : "var(--k-amber)";
  const adminText =
    state.newAdmin === "detected"
      ? `${state.newAdminCount} new or newly elevated since the baseline`
      : state.newAdmin === "baseline"
        ? "baseline recorded; no prior comparison yet"
        : "no new privileged account since the baseline";
  const adminTone = state.newAdmin === "detected" ? "var(--k-red)" : state.newAdmin === "baseline" ? "var(--k-faint)" : "var(--k-green)";
  const fimText =
    state.fim === "change-detected"
      ? `mass-change detected (${state.fimChanges} files in 24h)`
      : state.fim === "clean"
        ? "no mass-change in the last 24h"
        : "source not wired (mass-change cannot be detected; no clean bill)";
  const fimTone = state.fim === "change-detected" ? "var(--k-red)" : state.fim === "clean" ? "var(--k-green)" : "var(--k-faint)";

  return (
    <Panel icon={KeyRound} title="Identity and access posture">
      <Row label="privileged accounts" value={`${state.privilegedCount} (${roles})`} />
      <Row label="MFA posture" value={mfaText} tone={mfaTone} />
      <Row label="new-admin detection" value={adminText} tone={adminTone} />
      <Row label="file-integrity (FIM)" value={fimText} tone={fimTone} />
      <Row label="end-user accounts" value={`${state.endUserCount} total · ${state.endUserNew24h} new in 24h`} />
      <div className={`${mono} px-5 py-3`} style={{ ...faint, borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }}>
        privileged accounts are inventoried at role and count level; end-user accounts only in aggregate. no account name, email or other end-user data is read, stored or shown. identity and access is a separate dimension and does not move the security posture score.
      </div>
    </Panel>
  );
}
