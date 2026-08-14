import { createHash } from "node:crypto";

import { AGREEMENT_TERMS } from "@/lib/agents/authorization-agreement";

/*
 * Single, versioned source of the ACTIVE-TESTING (Rules of Engagement) consent text and executed
 * agreement body, the Layer 3 parallel of authorization-agreement.ts. The consent is STRONGER than
 * the read-only host-agent consent: the client acknowledges ACTIVE and potentially DISRUPTIVE
 * testing of the exact targets, the time window, the staging/production designation, and the
 * hosting-provider Acceptable Use Policy. Counsel finalises the wording in ONE place (this module);
 * everything is PLACEHOLDER pending legal review. The consent is content-addressed (a sha256 over
 * its exact text) so a recorded acknowledgment is provably tied to the precise wording shown.
 */

// PLACEHOLDER pending legal review. The stronger active-testing consent. Bump `version` whenever the
// text changes; the hash is derived from the text and recorded on signature.
export const ACTIVE_TEST_CONSENT_TEMPLATE = {
  version: "active-testing-consent-2026-06-draft-1",
  text: [
    "Active-testing authorization and acknowledgment (PLACEHOLDER pending legal review).",
    "",
    "By signing, I confirm that I am authorized to act for the organization named in this authorization, and I authorize Korrith to perform ACTIVE security testing of the exact targets (hosts and domains), test types and intensity, within the permitted time window, set out below.",
    "I understand this is ACTIVE and POTENTIALLY DISRUPTIVE testing, not read-only observation: it interacts with the targets and may, despite care, cause service disruption, errors, or load. I accept that risk for the targets and window authorized.",
    "I confirm the designated environment (staging or production) is correct, and I understand that production targets are tested only where this authorization explicitly permits production.",
    "I confirm that the testing authorized here is permitted by the Acceptable Use Policy of the hosting provider(s) for these targets, and that I am authorized to grant that permission.",
    "I understand this authorization is OFF by default: no test runs unless it is explicitly armed for the engagement, within the window, and the global kill-switch is not engaged; it can be revoked or halted at any time, and expiry, revocation, disarming or the kill-switch stops all active testing immediately.",
    "I acknowledge that this authorization, the resulting executed agreement, and the test records are processed and retained as described in the executed agreement, and that this consent is recorded with its version and a content hash, the time of acknowledgment, and the request metadata of the signing. The only personal data recorded is the signatory name and title on each side.",
  ].join("\n"),
} as const;

export function activeTestConsentContentHash(text: string = ACTIVE_TEST_CONSENT_TEMPLATE.text): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export type ActiveTestAgreementInput = {
  operatorOrgName: string;
  clientName: string;
  engagementRef: string;
  targetHosts: string[];
  targetDomains: string[];
  testTypes: string[];
  intensity: string;
  environment: string;
  startsAt: Date;
  expiresAt: Date;
  authorizedBy: string;
  aupProvider: string;
  aupAttestedBy: string;
};

export type ExecutedActiveTestAgreementInput = ActiveTestAgreementInput & {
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

// PLACEHOLDER pending legal review. The ONE place the active-testing agreement body wording lives,
// as raw clause text with the fixed terms interpolated. Both the executed PDF and the signing page
// render from this exact text (one-place swap).
function clauseTexts(input: { operatorOrgName: string; clientName: string; engagementRef: string; environment: string }): string[] {
  return [
    `This Active Testing Rules of Engagement Agreement (the "Agreement") is entered into between ${input.operatorOrgName} ("Korrith") and ${input.clientName} ("Client"), and governs ACTIVE security testing by Korrith of the targets described in Schedule A, under engagement reference ${input.engagementRef}.`,
    `Scope and nature. Client authorizes Korrith to perform active testing solely against the exact targets, test types, intensity and time window in Schedule A. This is ACTIVE testing that interacts with the targets and, despite reasonable care, may cause disruption, errors or load. Korrith shall not test any target, test type, intensity or time outside Schedule A.`,
    `Environment. The designated environment is ${input.environment}. Production targets are tested only where Schedule A designates production; otherwise testing is confined to staging.`,
    `Acceptable use. Client confirms that the authorized testing is permitted by the Acceptable Use Policy of the hosting provider(s) for the targets, as attested in Schedule A, and that Client is authorized to grant that permission.`,
    `Off by default and controls. No test runs unless this authorization is explicitly armed for the engagement, within the window, and the global kill-switch is not engaged. Expiry, revocation, disarming, or the kill-switch stops all active testing immediately.`,
    `Data protection. The only personal data processed for this Agreement is the signatory name and title recorded for each party. Test records and this Agreement are retained for ${AGREEMENT_TERMS.retentionPeriod}, after which they are deleted in the ordinary course.`,
    `Limitation of liability. To the maximum extent permitted by law, each party's aggregate liability arising out of or relating to this Agreement is limited to the fees paid or payable for the engagement during ${AGREEMENT_TERMS.liabilityCapWindow}. Neither party is liable for indirect, incidental, or consequential damages.`,
    `Governing law and venue. This Agreement is governed by the laws of the State of ${AGREEMENT_TERMS.governingState}, without regard to its conflict-of-laws rules, and the parties submit to the exclusive jurisdiction of ${AGREEMENT_TERMS.courtVenue}.`,
  ];
}

export function activeTestScheduleRows(input: ActiveTestAgreementInput): { label: string; value: string }[] {
  return [
    { label: "Client", value: input.clientName },
    { label: "Engagement reference", value: input.engagementRef },
    { label: "Authorized target hosts", value: input.targetHosts.join(", ") || "none" },
    { label: "Authorized target domains", value: input.targetDomains.join(", ") || "none" },
    { label: "Authorized test types", value: input.testTypes.join(", ") || "none" },
    { label: "Intensity ceiling", value: input.intensity },
    { label: "Environment", value: input.environment },
    { label: "Permitted time window", value: `${fmtDate(input.startsAt)} to ${fmtDate(input.expiresAt)}` },
    { label: "Hosting-provider AUP", value: `attested for ${input.aupProvider} by ${input.aupAttestedBy}` },
    { label: "Korrith signatory (drafted by)", value: input.authorizedBy },
  ];
}

const PLACEHOLDER_NOTE = "PLACEHOLDER pending legal review. The agreement body and fixed terms below are drafts for counsel to finalize; Schedule A is populated from the Korrith Rules of Engagement record.";
const FOOTER_NOTE = "This Rules of Engagement agreement is generated by Korrith from the online authorization record. All authorization is performed online; there is no paper path. PLACEHOLDER pending legal review.";

// The full agreement for the signing page (React renders and escapes; text is raw). Same body,
// terms and Schedule A that render into the executed PDF, so the client reads exactly what they sign.
export type ActiveTestAgreementBodyView = { placeholder: string; clauses: string[]; schedule: { label: string; value: string }[]; footer: string };
export function activeTestAgreementBodyView(input: ActiveTestAgreementInput): ActiveTestAgreementBodyView {
  return {
    placeholder: PLACEHOLDER_NOTE,
    clauses: clauseTexts(input),
    schedule: activeTestScheduleRows(input),
    footer: FOOTER_NOTE,
  };
}

// Render the executed Rules of Engagement agreement as a standalone A4 HTML document for the
// headless-Chromium PDF path. Schedule A from the record; both signatures; consent version and hash.
export function renderExecutedActiveTestAgreementHtml(input: ExecutedActiveTestAgreementInput): string {
  const body = clauseTexts(input)
    .map((p, i) => `<p class="clause"><span class="cl-no">${i + 1}.</span> ${esc(p)}</p>`)
    .join("\n");
  const schedule = activeTestScheduleRows(input)
    .map(({ label, value }) => `<tr><th>${esc(label)}</th><td>${esc(value)}</td></tr>`)
    .join("\n");

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"/>
<title>Executed Active Testing Rules of Engagement Agreement</title>
<style>
  :root { --ink:#0b1220; --sub:#475569; --line:#cbd5e1; --blue:#2563eb; }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; }
  body { font-family: "Inter", system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif; color: var(--ink); font-size: 11px; line-height: 1.6; }
  .page { width: 210mm; min-height: 297mm; padding: 22mm 20mm; }
  .mono { font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  header.doc { border-bottom: 2px solid var(--ink); padding-bottom: 10px; margin-bottom: 16px; display: flex; justify-content: space-between; align-items: flex-end; }
  header.doc h1 { font-size: 15px; margin: 0; letter-spacing: 0.3px; }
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
    <h1>Active Testing Rules of Engagement Agreement</h1>
    <div class="meta">Executed ${fmtStamp(input.countersignedAt)}<br/>Engagement ${esc(input.engagementRef)}</div>
  </header>
  <div class="placeholder">${esc(PLACEHOLDER_NOTE)}</div>
  ${body}
  <h2 class="sec">Schedule A: Rules of Engagement detail (from the Korrith record)</h2>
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
    <b>Active-testing consent of record.</b> The client acknowledged the versioned active-testing consent (active and potentially disruptive testing) before signing.
    <br/>Consent version: <span class="mono">${esc(input.consentVersion)}</span>
    <br/>Consent content hash (sha256): <span class="mono">${esc(input.consentHash)}</span>
    <br/>Acknowledged ${fmtStamp(input.consentAckAt)}
  </div>
  <footer class="doc">${esc(FOOTER_NOTE)}</footer>
</div></body></html>`;
}
