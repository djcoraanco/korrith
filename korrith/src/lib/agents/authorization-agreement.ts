import { createHash } from "node:crypto";

import { capabilityPlainLabel } from "@/lib/agents/host-agent";

/*
 * Single, versioned source of the authorization-and-protection legal text and the executed
 * agreement body. Counsel finalises the wording in EXACTLY two places: CONSENT_TEMPLATE.text (the
 * consent shown in the signing modal) and AGREEMENT_TERMS / AGREEMENT_BODY (the executed PDF). Both
 * are PLACEHOLDER pending legal review; the delivered Word master is the human-readable reference
 * for the body template. The consent is content-addressed (a sha256 hash over its exact text) so a
 * recorded acknowledgment is provably tied to the precise wording the client saw, and a token can
 * never be signed against stale consent.
 *
 * Nothing here is fabricated product behaviour: the terms are clearly flagged placeholders and the
 * online flow records exactly what was shown and acknowledged.
 */

// PLACEHOLDER pending legal review. Counsel replaces `text` with the final consent wording. Bump
// `version` whenever the text changes; the hash is derived from the text and recorded on signature.
export const CONSENT_TEMPLATE = {
  version: "host-agent-consent-2026-06-draft-1",
  // PLACEHOLDER consent-and-protection text. Plain language, online-only (no paper path).
  text: [
    "Authorization and data-protection acknowledgment (PLACEHOLDER pending legal review).",
    "",
    "By signing, I confirm that I am authorized to act for the organization named in this authorization, and I authorize the read-only, outbound-only Korrith host agent to operate within the hosts, capability scope and validity window shown, for the engagement referenced.",
    "I understand the agent is read-only and outbound-only: it observes host and application posture and sends signed evidence to Korrith; it does not act on, change, or open inbound access to any host.",
    "I understand the agent applies strict data minimization: it reports counts, versions, roles and status only, and never an account name, email address, or file content. The only personal data recorded for this authorization is the signatory name and title on each side.",
    "I understand this authorization can be revoked at any time, that it expires on the date shown, and that an expired or revoked authorization stops all collection.",
    "I acknowledge that this authorization, the resulting executed agreement, and the evidence collected are processed and retained as described in the executed agreement, and that this consent is recorded with its version and a content hash, the time of acknowledgment, and the request metadata of the signing.",
  ].join("\n"),
} as const;

// The exact content hash of the consent text the client must acknowledge. Recorded on signature so
// the acknowledgment is provably bound to this precise wording.
export function consentContentHash(text: string = CONSENT_TEMPLATE.text): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

// PLACEHOLDER pending legal review. The fixed commercial / legal terms that render into the
// executed agreement body. Counsel finalises these values; they are interpolated into AGREEMENT_BODY
// so the wording lives in one place.
export const AGREEMENT_TERMS = {
  governingState: "Delaware", // PLACEHOLDER pending legal review
  courtVenue: "the state and federal courts located in Delaware", // PLACEHOLDER pending legal review
  liabilityCapWindow: "the twelve (12) month period preceding the claim", // PLACEHOLDER pending legal review
  retentionPeriod: "twenty-four (24) months following expiry or revocation of this authorization", // PLACEHOLDER pending legal review
} as const;

export type ExecutedAgreementInput = {
  operatorOrgName: string;
  clientName: string;
  engagementRef: string;
  hosts: string[];
  capabilities: string[];
  startsAt: Date;
  expiresAt: Date;
  // The two-party signatures (name and title only as signatory PII).
  authorizedBy: string; // operator drafting signatory
  clientSignedBy: string;
  clientSignedTitle: string;
  clientSignedAt: Date;
  countersignedBy: string;
  countersignedAt: Date;
  consentVersion: string;
  consentHash: string;
  consentAckAt: Date;
};

function esc(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
function fmtDate(d: Date): string {
  return d.toISOString().slice(0, 10);
}
function fmtStamp(d: Date): string {
  return `${d.toISOString().slice(0, 10)} ${d.toISOString().slice(11, 19)} UTC`;
}

// PLACEHOLDER pending legal review. The ONE place the executed agreement body wording lives, as
// raw (unescaped) clause text with the fixed terms interpolated. Both the executed PDF and the
// client signing page render from this exact text, so counsel finalizes the wording in one place
// (the delivered Word master is the reference). Schedule A is populated from the authorization
// record, never hand-entered.
export type AgreementBodyInput = {
  operatorOrgName: string;
  clientName: string;
  engagementRef: string;
  hosts: string[];
  capabilities: string[];
  startsAt: Date;
  expiresAt: Date;
  authorizedBy: string;
};

function agreementClauseTexts(input: { operatorOrgName: string; clientName: string; engagementRef: string }): string[] {
  return [
    `This Host Agent Authorization Agreement (the "Agreement") is entered into between ${input.operatorOrgName} ("Korrith") and ${input.clientName} ("Client"), and governs the authorization of the read-only Korrith host agent described in Schedule A, under engagement reference ${input.engagementRef}.`,
    `Scope and nature. Client authorizes Korrith to operate the read-only, outbound-only host agent solely within the hosts, capability scope and validity window set out in Schedule A. The agent observes posture and transmits signed evidence to Korrith; it does not act on, modify, or open inbound access to any host. Korrith shall not exceed the authorized scope.`,
    `Data protection. The agent applies strict data minimization: it collects counts, versions, roles and status only, and never an account name, email address, or file content. The only personal data processed for this Agreement is the signatory name and title recorded for each party. Evidence and this Agreement are retained for ${AGREEMENT_TERMS.retentionPeriod}, after which they are deleted in the ordinary course.`,
    `Term and termination. This authorization is effective for the validity window in Schedule A and may be revoked by Client at any time. Expiry or revocation stops all collection; an expired, revoked, or rejected authorization disables enrollment.`,
    `Limitation of liability. To the maximum extent permitted by law, each party's aggregate liability arising out of or relating to this Agreement is limited to the fees paid or payable for the engagement during ${AGREEMENT_TERMS.liabilityCapWindow}. Neither party is liable for indirect, incidental, or consequential damages.`,
    `Governing law and venue. This Agreement is governed by the laws of the State of ${AGREEMENT_TERMS.governingState}, without regard to its conflict-of-laws rules, and the parties submit to the exclusive jurisdiction of ${AGREEMENT_TERMS.courtVenue}.`,
    `Entire agreement. This Agreement, together with the referenced engagement, is the entire agreement between the parties regarding the host agent authorization and supersedes any prior understanding on that subject.`,
  ];
}

// Schedule A rows, populated from the authorization record (raw values). Shared by the PDF and the
// signing page so the schedule the client reads is exactly the schedule the executed PDF carries.
export function agreementScheduleRows(input: AgreementBodyInput): { label: string; value: string }[] {
  return [
    { label: "Client", value: input.clientName },
    { label: "Engagement reference", value: input.engagementRef },
    { label: "Authorized hosts", value: input.hosts.join(", ") },
    { label: "Authorized capability scope", value: input.capabilities.map((c) => capabilityPlainLabel(c)).join("; ") },
    { label: "Validity window", value: `${fmtDate(input.startsAt)} to ${fmtDate(input.expiresAt)}` },
    { label: "Korrith signatory (drafted by)", value: input.authorizedBy },
  ];
}

const AGREEMENT_PLACEHOLDER_NOTE = "PLACEHOLDER pending legal review. The agreement body and fixed terms below are drafts for counsel to finalize; Schedule A is populated from the Korrith authorization record.";
const AGREEMENT_FOOTER_NOTE = "This agreement is generated by Korrith from the online authorization record. All authorization is performed online; there is no paper path. PLACEHOLDER pending legal review.";

// The full agreement as structured data for the client signing page (React renders and escapes it,
// so the text is raw). It is the SAME body, terms and Schedule A that render into the executed PDF,
// so the client reads exactly what they sign. The signatures are not shown here (not yet signed).
export type AgreementBodyView = { placeholder: string; clauses: string[]; schedule: { label: string; value: string }[]; footer: string };
export function agreementBodyView(input: AgreementBodyInput): AgreementBodyView {
  return {
    placeholder: AGREEMENT_PLACEHOLDER_NOTE,
    clauses: agreementClauseTexts(input),
    schedule: agreementScheduleRows(input),
    footer: AGREEMENT_FOOTER_NOTE,
  };
}

// Render the executed agreement as a standalone, self-contained A4 HTML document (no external
// network), suitable for printing to PDF with the existing headless-Chromium path. Schedule A is
// populated entirely from the authorization record; the signature block carries both names, titles
// and timestamps; the consent version and content hash are recorded on the document.
export function renderExecutedAgreementHtml(input: ExecutedAgreementInput): string {
  const body = agreementClauseTexts(input)
    .map((p, i) => `<p class="clause"><span class="cl-no">${i + 1}.</span> ${esc(p)}</p>`) // numbered clauses
    .join("\n");
  const schedule = agreementScheduleRows(input)
    .map(({ label, value }) => `<tr><th>${esc(label)}</th><td>${esc(value)}</td></tr>`)
    .join("\n");

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"/>
<title>Executed Host Agent Authorization Agreement</title>
<style>
  :root { --ink:#0b1220; --sub:#475569; --line:#cbd5e1; --blue:#2563eb; }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; }
  body { font-family: "Inter", system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif; color: var(--ink); font-size: 11px; line-height: 1.6; }
  .page { width: 210mm; min-height: 297mm; padding: 22mm 20mm; }
  .mono { font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  header.doc { border-bottom: 2px solid var(--ink); padding-bottom: 10px; margin-bottom: 16px; display: flex; justify-content: space-between; align-items: flex-end; }
  header.doc h1 { font-size: 16px; margin: 0; letter-spacing: 0.3px; }
  header.doc .meta { text-align: right; color: var(--sub); font-size: 9.5px; }
  .placeholder { background: #fff7ed; border: 1px solid #fdba74; color: #9a3412; padding: 6px 10px; font-size: 9.5px; margin-bottom: 14px; }
  .clause { margin: 0 0 9px 0; text-align: justify; }
  .cl-no { color: var(--blue); font-weight: 600; margin-right: 4px; }
  h2.sec { font-size: 12px; margin: 20px 0 8px; border-bottom: 1px solid var(--line); padding-bottom: 4px; }
  table.schedule { width: 100%; border-collapse: collapse; }
  table.schedule th, table.schedule td { border: 1px solid var(--line); padding: 6px 8px; text-align: left; vertical-align: top; font-size: 10px; }
  table.schedule th { width: 38%; background: #f1f5f9; color: var(--sub); font-weight: 600; }
  .sigs { display: flex; gap: 18px; margin-top: 14px; }
  .sig { flex: 1 1 0; border: 1px solid var(--line); padding: 10px 12px; }
  .sig .role { font-size: 9px; color: var(--sub); text-transform: uppercase; letter-spacing: 0.5px; }
  .sig .name { font-size: 13px; margin-top: 6px; }
  .sig .title { font-size: 10px; color: var(--sub); }
  .sig .stamp { font-size: 9px; color: var(--sub); margin-top: 8px; }
  .consent { margin-top: 16px; border: 1px solid var(--line); padding: 10px 12px; font-size: 9.5px; color: var(--sub); }
  .consent b { color: var(--ink); }
  footer.doc { margin-top: 18px; border-top: 1px solid var(--line); padding-top: 8px; font-size: 9px; color: var(--sub); }
</style></head>
<body><div class="page">
  <header class="doc">
    <h1>Host Agent Authorization Agreement</h1>
    <div class="meta">Executed ${fmtStamp(input.countersignedAt)}<br/>Engagement ${esc(input.engagementRef)}</div>
  </header>
  <div class="placeholder">PLACEHOLDER pending legal review. The agreement body and fixed terms below are drafts for counsel to finalize; Schedule A is populated from the Korrith authorization record.</div>
  ${body}
  <h2 class="sec">Schedule A &ndash; Authorization detail (from the Korrith record)</h2>
  <table class="schedule"><tbody>${schedule}</tbody></table>
  <h2 class="sec">Signatures</h2>
  <div class="sigs">
    <div class="sig">
      <div class="role">Client (e-signed online)</div>
      <div class="name mono">${esc(input.clientSignedBy)}</div>
      <div class="title">${esc(input.clientSignedTitle)}</div>
      <div class="stamp mono">Signed ${fmtStamp(input.clientSignedAt)}</div>
    </div>
    <div class="sig">
      <div class="role">Korrith (countersigned)</div>
      <div class="name mono">${esc(input.countersignedBy)}</div>
      <div class="title">Korrith reviewer</div>
      <div class="stamp mono">Countersigned ${fmtStamp(input.countersignedAt)}</div>
    </div>
  </div>
  <div class="consent">
    <b>Consent of record.</b> The client acknowledged the versioned authorization-and-protection consent before signing.
    <br/>Consent version: <span class="mono">${esc(input.consentVersion)}</span>
    <br/>Consent content hash (sha256): <span class="mono">${esc(input.consentHash)}</span>
    <br/>Acknowledged ${fmtStamp(input.consentAckAt)}
  </div>
  <footer class="doc">This executed agreement was generated by Korrith from the online authorization record. All authorization is performed online; there is no paper path. PLACEHOLDER pending legal review.</footer>
</div></body></html>`;
}
