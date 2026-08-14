import { ShieldCheck, ShieldAlert, Clock, HelpCircle } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import type {
  RemediationVerification,
  RemediationVerificationModel,
  RemediationVerificationState,
} from "@/lib/agents/remediation-verification";

/*
 * Remediation verification surface (SURFACE ONLY). It renders the Stage-1 four-state reader verbatim; it
 * changes no state, no proof logic and no score. Each of the four states is rendered DISTINCTLY so none can
 * be mistaken for another:
 *   - proven-closed        -- the ONLY "proven" (green) treatment, and only with its real re-validation ref.
 *   - re-validation-failed -- THE MOST PROMINENT: loud, urgent, still-open truth (the fix did not work).
 *   - claimed-fixed-unverified -- a neutral "awaiting verification" CLAIM, never green, never closed.
 *   - could-not-re-validate    -- honest-unavailable with its reason, distinct from both.
 * Estate renders counts only (no single client's finding); client renders its own per-finding states.
 */

const STATE_ORDER: RemediationVerificationState[] = [
  "re-validation-failed", // loudest first
  "claimed-fixed-unverified",
  "could-not-re-validate",
  "proven-closed",
];

const STATE_META: Record<RemediationVerificationState, { label: string; tone: string }> = {
  "re-validation-failed": { label: "still exposed", tone: "var(--k-red)" },
  "claimed-fixed-unverified": { label: "awaiting verification", tone: "var(--k-amber)" },
  "could-not-re-validate": { label: "could not re-validate", tone: "var(--k-faint)" },
  "proven-closed": { label: "proven-closed", tone: "var(--k-green)" },
};

function d(x: Date | null): string {
  return x ? x.toISOString().slice(0, 10) : "unknown";
}

function reValidationLabel(v: Extract<RemediationVerification, { state: "proven-closed" }>): string {
  return v.reValidation.kind === "sweep-reverify"
    ? `re-scan ${v.reValidation.verifyingScanEventId.slice(0, 12)}`
    : `a gated breach re-check (${v.reValidation.reCheckedAt.slice(0, 10)})`;
}

function couldNotReason(reason: string): string {
  switch (reason) {
    case "gate-denied":
      return "re-validation requires authorization (the gated re-check needs a current active-testing authorization); nothing was closed";
    case "scan-unavailable":
      return "the re-scan could not complete (target unavailable); the finding stays open";
    case "unconfirmed":
      return "the gated re-check ran but could not re-confirm the exposure; the finding is not closed";
    default:
      return "no on-demand re-validation is wired for this finding's check; run a full sweep to re-verify";
  }
}

// One finding's honest verification line, rendered per its state. re-validation-failed carries a loud red
// bar; proven-closed the only green; claimed-fixed neutral amber; could-not faint.
export function RemediationStateRow({ title, verification }: { title: string; verification: RemediationVerification }) {
  const meta = STATE_META[verification.state];
  const loud = verification.state === "re-validation-failed";
  const detail = (() => {
    switch (verification.state) {
      case "proven-closed":
        return `found ${d(verification.foundAt)} → proven-closed ${d(verification.provenClosedAt)} by ${reValidationLabel(verification)}. A signed proof-of-remediation is issuable on the Attestations page.`;
      case "re-validation-failed":
        return `you marked this fixed; we re-checked on ${d(verification.reRanAt)} and it is STILL LIVE — ${verification.stillExposed.detail}.`;
      case "claimed-fixed-unverified":
        return `marked fixed ${d(verification.markedFixedAt)}, but Korrith has not re-validated it — ${verification.note}. This is a claim, not a proven closure.`;
      case "could-not-re-validate":
        return couldNotReason(verification.reason);
    }
  })();
  return (
    <div
      className="flex flex-wrap items-start gap-3 px-5 py-3"
      style={{ borderTop: "1px solid var(--k-line)", background: loud ? "color-mix(in srgb, var(--k-red) 7%, transparent)" : undefined }}
    >
      <span style={{ width: 3, alignSelf: "stretch", background: meta.tone, flexShrink: 0 }} />
      <div style={{ flex: "2 1 300px", minWidth: 0 }}>
        <div style={{ fontSize: 14, color: "var(--k-text)", lineHeight: 1.35 }}>
          {title}
          <span className="font-mono" style={{ fontSize: 10, color: meta.tone, marginLeft: 8, textTransform: "uppercase", letterSpacing: "0.04em", fontWeight: loud ? 600 : 400 }}>
            {loud ? "⚠ " : ""}{meta.label}
          </span>
        </div>
        <div className="font-mono" style={{ fontSize: 11, color: loud ? "var(--k-red)" : "var(--k-sub)", marginTop: 3, lineHeight: 1.5 }}>{detail}</div>
      </div>
    </div>
  );
}

// A compact one-line chip of a finding's remediation-verification state, for the finding-detail page.
export function RemediationStateChip({ verification }: { verification: RemediationVerification }) {
  const meta = STATE_META[verification.state];
  const loud = verification.state === "re-validation-failed";
  const text = (() => {
    switch (verification.state) {
      case "proven-closed":
        return `Proven-closed ${d(verification.provenClosedAt)} by ${reValidationLabel(verification)} (found ${d(verification.foundAt)}). Signed proof issuable on Attestations.`;
      case "re-validation-failed":
        return `Still exposed: re-checked ${d(verification.reRanAt)}, ${verification.stillExposed.detail}. Marked fixed, but it is still live.`;
      case "claimed-fixed-unverified":
        return `Claimed fixed ${d(verification.markedFixedAt)}, not re-validated by Korrith — ${verification.note}. Awaiting verification, not a proven closure.`;
      case "could-not-re-validate":
        return `Could not re-validate: ${couldNotReason(verification.reason)}.`;
    }
  })();
  return (
    <div className="font-mono" style={{ fontSize: 12, color: loud ? "var(--k-red)" : "var(--k-sub)", lineHeight: 1.6, display: "flex", alignItems: "flex-start", gap: 8 }}>
      <span style={{ width: 7, height: 7, borderRadius: 9, background: meta.tone, marginTop: 5, flexShrink: 0 }} />
      <span>
        <span style={{ color: meta.tone, textTransform: "uppercase", letterSpacing: "0.04em", fontWeight: loud ? 600 : 400 }}>{loud ? "⚠ " : ""}{meta.label}</span> — {text}
      </span>
    </div>
  );
}

export function RemediationVerificationPanel({ model, boundary }: { model: RemediationVerificationModel; boundary: "estate" | "client" }) {
  const total = STATE_ORDER.reduce((n, s) => n + model.summary[s], 0);
  const failed = model.summary["re-validation-failed"];
  return (
    <Panel
      icon={failed ? ShieldAlert : ShieldCheck}
      title="Remediation verification"
      right={
        <span className="font-mono" style={{ fontSize: 11, color: failed ? "var(--k-red)" : "var(--k-faint)" }}>
          {failed ? `${failed} still exposed` : `${model.summary["proven-closed"]} proven-closed`}
        </span>
      }
    >
      <div className="px-5 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: total ? "1px solid var(--k-line)" : "none", lineHeight: 1.6 }}>
        Did the fix actually work? Each remediated finding is re-checked by re-running the specific validation that found it. Proven-closed only on a real re-validation; a fix that did not work reads still-exposed; a finding merely marked fixed is awaiting verification, never closed.
      </div>

      {/* Four-state count strip */}
      <div className="px-4 py-3" style={{ display: "flex", flexWrap: "wrap", gap: 16, borderBottom: total && boundary === "client" ? "1px solid var(--k-line)" : "none" }}>
        {STATE_ORDER.map((s) => {
          const meta = STATE_META[s];
          return (
            <div key={s} className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
              <span style={{ color: meta.tone, fontSize: 18 }}>{model.summary[s]}</span> {meta.label}
            </div>
          );
        })}
      </div>

      {total === 0 ? (
        <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
          No remediated findings to verify yet. A finding appears here once it is closed or an on-demand retest runs.
        </div>
      ) : boundary === "estate" ? (
        <div className="px-5 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", lineHeight: 1.6 }}>
          Portfolio counts only, across the book. No single client&apos;s finding is shown here; open a client profile to see its per-finding remediation verification and its signed proof-of-remediation.
        </div>
      ) : (
        // Client: per-finding, ordered by prominence (re-validation-failed first).
        [...model.entries]
          .sort((a, b) => STATE_ORDER.indexOf(a.verification.state) - STATE_ORDER.indexOf(b.verification.state))
          .map((e) => <RemediationStateRow key={e.findingId} title={e.title} verification={e.verification} />)
      )}
    </Panel>
  );
}
