import { BadgeCheck, ShieldQuestion, History, FileLock2, ShieldCheck } from "lucide-react";

import { requireOperator } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import type { AttestationBody } from "@/lib/agents/posture-attestation";
import { attestationFreshness } from "@/lib/agents/attestation-lifecycle";
import { verifyAttestation, type SharedAttestation } from "@/lib/agents/attestation-verifier";
import { Panel } from "@/components/instrument/instrument";
import { IssuePostureButton, IssueNonExposureButton, IssueRemediationButton, AttestationVerifier } from "@/app/(dashboard)/attestations/client";

/*
 * Attestations front door (SURFACING ONLY). It READS the latest persisted attestations for the scope and
 * surfaces the EXISTING capabilities verbatim: issue/view a posture attestation (1.1), the independent
 * verifier (1.2), lifecycle freshness/expiry/revocation (1.3), and the proof-of-non-exposure tested-absent
 * claims (1.4). It changes no capability logic and moves no score. A client sees only its own; the estate
 * sees a counts-only portfolio. Honest states are rendered as the capability emits them.
 */
export const dynamic = "force-dynamic";

type AttRow = { id: string; kind: string; scopeLabel: string; body: unknown; contentHash: string; signature: string; algorithm: string; postQuantum: boolean; publicKey: string; publicKeyId: string; status: string; expiresAt: Date | null; revokedReason: string | null; createdAt: Date };

function toShared(r: AttRow): SharedAttestation {
  return { attestationId: r.id, kind: r.kind as SharedAttestation["kind"], body: r.body as AttestationBody, contentHash: r.contentHash, signature: r.signature, algorithm: r.algorithm, postQuantum: r.postQuantum, publicKey: r.publicKey, publicKeyId: r.publicKeyId };
}

export default async function AttestationsPage() {
  const t = await requireOperator();
  const scope = await getActiveScope(t);
  const scopeKey = scope.kind === "client" ? `client:${scope.clientId}` : "estate";
  const postureKind = scope.kind === "client" ? "client" : "estate-portfolio";
  const nonExpKind = scope.kind === "client" ? "client-non-exposure" : "estate-non-exposure-portfolio";

  const remKind = scope.kind === "client" ? "client-remediation" : "estate-remediation-portfolio";

  const posture = (await prisma.attestation.findFirst({ where: { orgId: t.orgId, scopeKey, kind: postureKind }, orderBy: { createdAt: "desc" } })) as AttRow | null;
  const nonExp = (await prisma.attestation.findFirst({ where: { orgId: t.orgId, scopeKey, kind: nonExpKind }, orderBy: { createdAt: "desc" } })) as AttRow | null;
  const rem = (await prisma.attestation.findFirst({ where: { orgId: t.orgId, scopeKey, kind: remKind }, orderBy: { createdAt: "desc" } })) as AttRow | null;
  const freshness = posture ? await attestationFreshness(t.orgId, posture.id) : null;
  const verdict = posture ? await verifyAttestation(toShared(posture), { ledger: true }) : null;
  const postureBody = posture ? (posture.body as AttestationBody) : null;
  const nonExpBody = nonExp ? (nonExp.body as AttestationBody) : null;
  const remBody = rem ? (rem.body as AttestationBody) : null;
  // The downloadable signed proof: the shared attestation JSON (offline-verifiable via the verifier above).
  const remShared = rem ? JSON.stringify(toShared(rem), null, 2) : "";
  const prefill = posture ? JSON.stringify(toShared(posture), null, 2) : "";
  const sub = (s: string) => (s.length > 22 ? s.slice(0, 22) + "..." : s);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {/* 1.1 Posture attestation: issue / view. */}
      <Panel icon={BadgeCheck} title="Posture attestation" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>assessment, not a certification</span>}>
        {posture && postureBody ? (
          <div className="font-mono" style={{ padding: "12px 16px", fontSize: 11.5, color: "var(--k-sub)", lineHeight: 1.7, display: "flex", flexDirection: "column", gap: 4 }}>
            <div><span style={{ color: "var(--k-text)" }}>{postureBody.scopeLabel}</span> · {postureBody.kind} · issued {posture.createdAt.toISOString().slice(0, 10)}</div>
            <div>{postureBody.empty ? "Honest-empty: no ledger-backed validated state to attest." : postureBody.kind === "estate-portfolio" ? `Portfolio: ${postureBody.portfolio?.clientCount ?? 0} clients, ${postureBody.portfolio?.totalValidatedExposures ?? 0} validated, ${postureBody.portfolio?.totalProvenClosed ?? 0} proven-closed (counts only).` : `${postureBody.claims.length} ledger-backed claim(s), each with a proof hash and a custody link.`}</div>
            <div style={{ color: "var(--k-faint)" }}>Signed {posture.algorithm} · key {sub(posture.publicKeyId)} · sig {sub(posture.signature)}</div>
            <div style={{ color: "var(--k-faint)", fontSize: 10.5 }}>{postureBody.pqStatus}</div>
            <div style={{ color: "var(--k-faint)", fontSize: 10.5, borderTop: "1px solid var(--k-line)", paddingTop: 7 }}>{postureBody.disclaimer}</div>
          </div>
        ) : (
          <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>No posture attestation issued yet for this scope.</div>
        )}
        <div style={{ borderTop: "1px solid var(--k-line)" }}><IssuePostureButton /></div>
      </Panel>

      {/* 1.2 Independent verifier. */}
      <Panel icon={ShieldQuestion} title="Verify an attestation" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>no Korrith account needed</span>}>
        <AttestationVerifier prefill={prefill} />
      </Panel>

      {/* 1.3 Lifecycle: freshness, expiry, revocation. */}
      <Panel icon={History} title="Lifecycle" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>honest staleness</span>}>
        {posture ? (
          <div className="font-mono" style={{ padding: "12px 16px", fontSize: 11.5, color: "var(--k-sub)", lineHeight: 1.7, display: "flex", flexDirection: "column", gap: 4 }}>
            <div>Status: <span style={{ color: posture.status === "active" ? "var(--k-green)" : "var(--k-amber)" }}>{posture.status}</span>{posture.revokedReason ? ` (${posture.revokedReason})` : ""}</div>
            <div>Freshness: <span style={{ color: freshness?.state === "fresh" ? "var(--k-green)" : "var(--k-amber)" }}>{freshness?.state ?? "n/a"}</span>{freshness ? ` (${freshness.reason})` : ""}</div>
            <div style={{ color: "var(--k-faint)" }}>Expires: {posture.expiresAt ? posture.expiresAt.toISOString().slice(0, 10) : "n/a"}. Verifier verdict now: <span style={{ color: verdict?.genuine ? "var(--k-green)" : "var(--k-amber)" }}>{verdict?.status ?? "n/a"}</span>.</div>
          </div>
        ) : (
          <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>Issue a posture attestation to see its lifecycle.</div>
        )}
      </Panel>

      {/* 1.4 Proof-of-non-exposure: tested-absent claims (not-tested is honest-unavailable, never absent). */}
      <Panel icon={FileLock2} title="Proof-of-non-exposure" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>tested-absent only</span>}>
        {nonExp && nonExpBody ? (
          nonExpBody.kind === "estate-non-exposure-portfolio" ? (
            <div className="font-mono" style={{ padding: "12px 16px", fontSize: 11.5, color: "var(--k-sub)", lineHeight: 1.7 }}>
              <div>Portfolio: {nonExpBody.portfolio?.clientCount ?? 0} clients, {nonExpBody.portfolio?.testedAbsentTotal ?? 0} tested-absent claim(s) (counts only).</div>
              <div style={{ color: "var(--k-faint)", fontSize: 10.5 }}>An untested exposure is honest-unavailable, never asserted absent.</div>
            </div>
          ) : nonExpBody.empty ? (
            <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>Honest-unavailable: no tested-absent claims. An untested exposure is never asserted absent.</div>
          ) : (
            <div>
              {nonExpBody.claims.map((c, i) => (
                <div key={c.findingId} className="font-mono" style={{ padding: "10px 16px", borderTop: i > 0 ? "1px solid var(--k-line)" : "none", fontSize: 11, color: "var(--k-sub)", lineHeight: 1.6 }}>
                  <div style={{ color: "var(--k-green)" }}>tested-absent: {c.title}</div>
                  <div style={{ color: "var(--k-faint)", fontSize: 10.5 }}>{c.proven}</div>
                </div>
              ))}
            </div>
          )
        ) : (
          <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>No proof-of-non-exposure issued yet.</div>
        )}
        <div style={{ borderTop: "1px solid var(--k-line)" }}><IssueNonExposureButton /></div>
      </Panel>

      {/* Proof-of-remediation: a signed statement that a specific exposure was found on X and PROVEN-CLOSED
          on Y by a real re-validation. Bounded (never a blanket clean); attaches ONLY to a real proven-closed.
          Reuses the same signer, and the verifier above verifies it offline. */}
      <Panel icon={ShieldCheck} title="Proof-of-remediation" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>proven-closed only</span>}>
        {rem && remBody ? (
          remBody.kind === "estate-remediation-portfolio" ? (
            <div className="font-mono" style={{ padding: "12px 16px", fontSize: 11.5, color: "var(--k-sub)", lineHeight: 1.7 }}>
              <div>Portfolio: {remBody.portfolio?.clientCount ?? 0} clients, {remBody.portfolio?.totalProvenClosed ?? 0} proven-closed claim(s) (counts only).</div>
              <div style={{ color: "var(--k-faint)", fontSize: 10.5 }}>A finding merely marked fixed, or still exposed on re-validation, is never a proof-of-remediation.</div>
            </div>
          ) : remBody.empty ? (
            <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>Honest-empty: nothing is proven-closed. A finding only earns a proof-of-remediation on a real re-validation.</div>
          ) : (
            <div>
              {remBody.claims.map((c, i) => (
                <div key={c.findingId} className="font-mono" style={{ padding: "10px 16px", borderTop: i > 0 ? "1px solid var(--k-line)" : "none", fontSize: 11, color: "var(--k-sub)", lineHeight: 1.6 }}>
                  <div style={{ color: "var(--k-green)" }}>proven-closed: {c.title}</div>
                  <div style={{ color: "var(--k-faint)", fontSize: 10.5 }}>{c.proven}</div>
                </div>
              ))}
              <div className="font-mono" style={{ padding: "10px 16px", borderTop: "1px solid var(--k-line)", fontSize: 10.5, color: "var(--k-faint)", lineHeight: 1.7 }}>
                <div>Signed {rem.algorithm} · key {sub(rem.publicKeyId)} · sig {sub(rem.signature)}</div>
                <div>{remBody.disclaimer}</div>
              </div>
              {/* The downloadable signed proof: copy this JSON to share; verify it offline in the verifier above. */}
              <div style={{ padding: "10px 16px", borderTop: "1px solid var(--k-line)" }}>
                <div className="font-mono" style={{ fontSize: 10.5, color: "var(--k-sub)", marginBottom: 6 }}>Signed proof-of-remediation (copy to share / verify offline):</div>
                <textarea readOnly value={remShared} spellCheck={false} className="font-mono" style={{ width: "100%", minHeight: 96, background: "var(--k-ink)", border: "1px solid var(--k-line)", color: "var(--k-text)", fontSize: 10, padding: "8px 10px", outline: "none", resize: "vertical", lineHeight: 1.4 }} />
              </div>
            </div>
          )
        ) : (
          <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>No proof-of-remediation issued yet for this scope.</div>
        )}
        <div style={{ borderTop: "1px solid var(--k-line)" }}><IssueRemediationButton /></div>
      </Panel>
    </div>
  );
}
