"use client";

import * as React from "react";
import { useActionState } from "react";
import { ShieldCheck, ShieldAlert, ShieldQuestion, Copy, Check, Clock } from "lucide-react";

import { InlineLoader } from "@/components/loader/inline-loader";
import { verifyDomainAction, type VerifyState } from "@/app/(dashboard)/cybersecurity/domains/actions";

/*
 * One domain's authorization controls, on both profiles. It shows the honest
 * verification state, the challenge token with a copy control, the two publish
 * methods (DNS TXT primary, well-known file fallback), and a verify-now button
 * that runs the real backend check. Loading while it runs; on return it shows an
 * honest success or the real failure reason. It never reports a pass the backend
 * did not confirm.
 */
export type DomainView = {
  id: string;
  name: string;
  status: string; // pending | verified | verification_failed | recheck_failed
  kind: string;
  method: string | null;
  token: string | null;
  rootApproval: string | null;
  challengeHost: string;
  fileUrl: string;
  verifiedAt: string | null;
  evidence: { resolver?: string; method?: string; note?: string } | null;
};

const ghost = {
  background: "transparent",
  border: "1px solid var(--k-line)",
  padding: "4px 10px",
  fontSize: 11,
  display: "inline-flex",
  alignItems: "center",
  gap: 6,
  cursor: "pointer",
} as const;

// A labeled, copyable record field: the value in a code box with its own copy
// button, so a non-technical customer can paste each DNS field exactly.
function CopyField({ label, value, note, tokenMark }: { label: string; value: string; note?: string; tokenMark?: boolean }) {
  const [copied, setCopied] = React.useState(false);
  const onCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // clipboard may be unavailable; the value stays visible to copy by hand.
    }
  };
  return (
    <div data-copy-field style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
      <span style={{ fontSize: 10.5, color: "var(--k-faint)", minWidth: 104 }}>{label}</span>
      <code {...(tokenMark ? { "data-domain-token": true } : {})} style={{ fontSize: 11, color: "var(--k-text)", background: "var(--k-hair)", padding: "3px 8px", wordBreak: "break-all", flex: "1 1 200px" }}>{value}</code>
      <button type="button" data-copy-button onClick={onCopy} style={{ ...ghost, color: copied ? "var(--k-green)" : "var(--k-blue)" }}>
        {copied ? <Check size={12} /> : <Copy size={12} />} {copied ? "copied" : "copy"}
      </button>
      {note ? <div style={{ flexBasis: "100%", fontSize: 10, color: "var(--k-faint)", marginLeft: 112 }}>{note}</div> : null}
    </div>
  );
}

function StatusBadge({ status }: { status: string }) {
  const map: Record<string, { label: string; color: string; Icon: typeof ShieldCheck }> = {
    verified: { label: "verified", color: "var(--k-green)", Icon: ShieldCheck },
    pending: { label: "pending verification", color: "var(--k-amber)", Icon: ShieldQuestion },
    verification_failed: { label: "verification failed", color: "var(--k-red)", Icon: ShieldAlert },
    recheck_failed: { label: "re-check failed", color: "var(--k-red)", Icon: ShieldAlert },
  };
  const m = map[status] ?? map.pending;
  return (
    <span className="font-mono" data-domain-status={status} style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11, color: m.color }}>
      <m.Icon size={13} /> {m.label}
    </span>
  );
}

export function DomainVerifyPanel({ domain }: { domain: DomainView }) {
  const [state, formAction, isPending] = useActionState<VerifyState, FormData>(verifyDomainAction, null);
  const [method, setMethod] = React.useState<"dns-txt" | "file">("dns-txt");

  // The host label the owner enters in their DNS panel: the part before the
  // domain (the provider appends the domain), for example "_korrith-challenge".
  const challengeLabel = domain.challengeHost.endsWith(`.${domain.name}`)
    ? domain.challengeHost.slice(0, -(domain.name.length + 1))
    : domain.challengeHost.split(".")[0];

  const awaitingApproval = domain.kind === "additional-root" && domain.rootApproval !== "approved";

  return (
    <div data-domain-row data-domain-name={domain.name} className="font-mono" style={{ padding: "14px 16px", borderTop: "1px solid var(--k-line)" }}>
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 12, justifyContent: "space-between" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 12, minWidth: 0 }}>
          <span style={{ fontSize: 13, color: "var(--k-text)", wordBreak: "break-all" }}>{domain.name}</span>
          <StatusBadge status={domain.status} />
          <span style={{ fontSize: 10, color: "var(--k-faint)" }}>{domain.kind}</span>
        </div>
        {domain.status === "verified" ? (
          <span style={{ fontSize: 10.5, color: "var(--k-sub)" }}>
            via {domain.method ?? "unknown"}{domain.verifiedAt ? ` · ${domain.verifiedAt}` : ""}
          </span>
        ) : null}
      </div>

      {domain.status === "verified" ? (
        <div data-domain-evidence style={{ marginTop: 8, fontSize: 10.5, color: "var(--k-faint)" }}>
          {domain.evidence?.note
            ? domain.evidence.note
            : `Backed by a captured check${domain.evidence?.resolver ? ` against ${domain.evidence.resolver}` : ""}. Re-checked on each sweep.`}
        </div>
      ) : awaitingApproval ? (
        <div data-domain-awaiting style={{ marginTop: 10, fontSize: 11, color: "var(--k-amber)", display: "inline-flex", alignItems: "center", gap: 6 }}>
          <Clock size={12} /> This is an additional root. It is in the operator approval queue and cannot be verified until approved.
        </div>
      ) : (
        <div style={{ marginTop: 10, display: "flex", flexDirection: "column", gap: 12 }}>
          {/* Method chooser: DNS TXT (primary) or the well-known file (fallback). */}
          <div style={{ display: "inline-flex", gap: 4 }}>
            {(["dns-txt", "file"] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setMethod(m)}
                style={{ ...ghost, color: method === m ? "var(--k-text)" : "var(--k-faint)", borderColor: method === m ? "var(--k-blue)" : "var(--k-line)" }}
              >
                {m === "dns-txt" ? "DNS TXT (primary)" : "File (fallback)"}
              </button>
            ))}
          </div>

          {method === "dns-txt" ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              <CopyField label="Type" value="TXT" />
              <CopyField
                label="Name or Host"
                value={challengeLabel}
                note="Enter only this. Your DNS provider appends the domain automatically. Do not use @."
              />
              <CopyField label="Value" value={domain.token ?? ""} tokenMark />
              <CopyField label="TTL" value="3600" note="One hour. The TTL does not affect verification; any value works." />
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              <CopyField label="File path" value="/.well-known/korrith-verify.txt" note={`Serve this over HTTPS at ${domain.fileUrl}`} />
              <CopyField label="File contents" value={domain.token ?? ""} tokenMark />
            </div>
          )}

          <div style={{ fontSize: 10.5, color: "var(--k-faint)", lineHeight: 1.6 }}>
            Only a confirmed check verifies a domain. Until then it is never scanned.
          </div>

          <form action={formAction} style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10 }}>
            <input type="hidden" name="domainId" value={domain.id} />
            <input type="hidden" name="method" value={method} />
            <button type="submit" data-domain-verify disabled={isPending} style={{ ...ghost, color: "var(--k-blue)", borderColor: "var(--k-blue)", opacity: isPending ? 0.7 : 1, cursor: isPending ? "default" : "pointer" }}>
              {isPending ? <InlineLoader size={11} /> : <ShieldCheck size={12} />} {isPending ? "checking" : "verify now"}
            </button>
            {state && !isPending ? (
              <span data-domain-verify-result data-ok={state.ok ? "1" : "0"} style={{ fontSize: 10.5, color: state.ok ? "var(--k-green)" : "var(--k-red)", display: "inline-flex", alignItems: "center", gap: 5 }}>
                {state.ok ? <Check size={11} /> : <ShieldAlert size={11} />} {state.reason}
              </span>
            ) : null}
          </form>
        </div>
      )}
    </div>
  );
}
