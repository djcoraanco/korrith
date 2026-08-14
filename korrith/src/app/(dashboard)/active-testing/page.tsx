import { Crosshair, ScrollText, Zap, FileSignature, Radar, KeyRound, Route, Bug, PackageOpen } from "lucide-react";

import { requireOperator } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import { activeTestAuthorizationsForScope, activeTestAuditForOrg, killSwitchState, canRunActiveTest, ACTIVE_TEST_TYPES, ADVERSARY_EMULATION_TEST_TYPE, EXPLOIT_VALIDATION_TEST_TYPE, type ActiveTestAuthorizationRow } from "@/lib/agents/active-testing";
import { validationRunsForOrg } from "@/lib/agents/safe-validation";
import { credentialRunsForOrg } from "@/lib/agents/credential-validation";
import { pathRunsForOrg } from "@/lib/agents/attack-path-validation";
import { proposeEmulationPlan, emulationRunsForOrg } from "@/lib/agents/adversary-emulation";
import { proposeThreatInformedPlan } from "@/lib/agents/threat-informed-emulation";
import { proposeExploitValidations, exploitValidationRunsForOrg } from "@/lib/agents/exploit-validation";
import { Panel } from "@/components/instrument/instrument";
import { relativeTime } from "@/lib/utils";
import { DraftActiveTestForm, ArmForm, DisarmButton, CountersignActiveForm, RejectActiveForm, RevokeActiveButton, ReissueActiveLinkButton, KillSwitchControl } from "@/components/cyber/active-test-controls";

/*
 * Layer 3 active-testing control surface (Phase 1: Rules of Engagement and safety foundation),
 * profile aware. It shows the Rules of Engagement authorizations and their honest state, the arm
 * and disarm controls, the armed engagements with their windows, and a prominent global
 * kill-switch. Off by default reads plainly: nothing acts until an active authorization is armed,
 * within its window, with the kill-switch up. THIS SURFACE RUNS NO ACTIVE TEST; it manages the gate.
 * Client-boundary safe: a client scope shows only that client's authorizations.
 */
export const dynamic = "force-dynamic";

const STATUS_TONE: Record<string, string> = { armed: "var(--k-amber)", active: "var(--k-green)", awaiting_client: "var(--k-blue)", awaiting_estate: "var(--k-amber)", expired: "var(--k-faint)", rejected: "var(--k-red)", revoked: "var(--k-faint)" };
const STATUS_LABEL: Record<string, string> = { armed: "ARMED (live this window)", active: "active, off (not armed)", awaiting_client: "awaiting client signature", awaiting_estate: "awaiting estate review", expired: "expired (cannot arm)", rejected: "rejected", revoked: "revoked" };

function targets(a: ActiveTestAuthorizationRow): string {
  return [...a.targetHosts, ...a.targetDomains].join(", ") || "none";
}

export default async function ActiveTestingPage() {
  const t = await requireOperator();
  const scope = await getActiveScope(t);
  const [auths, audit, clients, kill, runs, credRuns, pathRuns] = await Promise.all([
    activeTestAuthorizationsForScope(t.orgId, scope),
    activeTestAuditForOrg(t.orgId),
    scope.kind === "estate" ? prisma.client.findMany({ where: { orgId: t.orgId, status: { not: "archived" } }, select: { id: true, name: true }, orderBy: { name: "asc" } }) : Promise.resolve([]),
    killSwitchState(t.orgId),
    validationRunsForOrg(t.orgId),
    credentialRunsForOrg(t.orgId),
    pathRunsForOrg(t.orgId),
  ]);
  const canManage = t.role === "owner" || t.role === "admin";
  const lockedClient = scope.kind === "client" ? { id: scope.clientId, name: scope.clientName } : undefined;
  const armed = auths.filter((a) => a.status === "armed");
  const stamp = (d: Date | null) => (d ? `${d.toISOString().slice(0, 10)} ${d.toISOString().slice(11, 16)} UTC` : null);

  // Adversary emulation (Phase 5) is operator-only: the proposed ATT&CK-mapped plan (grounded,
  // walks nothing), each step's gate-decision PREVIEW (audit off, never an execution), the recent
  // emulation runs (per-step status and cleanup), and whether any armed authorization carries the
  // required instability acknowledgment. Only on the estate console.
  const showEmulation = scope.kind === "estate" && canManage;
  // Threat-informed plans (actor-attributed) lead; fall back to the generic exposure-grounded plan
  // when no active actor maps to a confirmed exposure. Both walk nothing.
  const threatPlans = showEmulation ? await proposeThreatInformedPlan(t.orgId, scope) : [];
  const emuPlans = !showEmulation ? [] : threatPlans.length ? threatPlans : await proposeEmulationPlan(t.orgId, scope);
  const emuSteps = emuPlans.flatMap((p) => p.steps);
  const emuStepGates = showEmulation
    ? await Promise.all(emuSteps.map(async (s) => ({ step: s, gate: await canRunActiveTest(t.orgId, { target: s.target, testType: ADVERSARY_EMULATION_TEST_TYPE, environment: "staging" }, { audit: false }) })))
    : [];
  const emuRuns = showEmulation ? await emulationRunsForOrg(t.orgId) : [];
  const emuAcked = armed.some((a) => a.instabilityAck);

  // Exploit validation (Phase 5a), operator-only: the proposed validations of already-found outdated
  // components, each target's gate-decision PREVIEW (audit off, never a detonation), and the recent
  // runs. Same harder gate as emulation (staging-only, instability-ack). Only on the estate console.
  const exploitItems = showEmulation ? await proposeExploitValidations(t.orgId, scope) : [];
  const exploitGates = showEmulation
    ? await Promise.all(exploitItems.map(async (it) => ({ item: it, gate: await canRunActiveTest(t.orgId, { target: it.target, testType: EXPLOIT_VALIDATION_TEST_TYPE, environment: "staging" }, { audit: false }) })))
    : [];
  const exploitRuns = showEmulation ? await exploitValidationRunsForOrg(t.orgId) : [];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-active-testing-page>
      <Panel
        icon={Crosshair}
        title={`Active testing · Rules of Engagement${scope.kind === "client" ? ` · ${scope.clientName}` : ""}`}
        right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{armed.length} armed</span>}
      >
        <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          Layer 3 active testing is OFF by default and fails closed. Nothing runs unless an authorization is active (owned or both-signed), explicitly ARMED for the engagement, within its window, staging (or it explicitly permits production), and the global kill-switch is up. This surface manages those Rules of Engagement; it runs no active test itself. Every authorization records a hosting-provider AUP attestation and a staging or production designation.
        </div>
      </Panel>

      {/* The prominent global kill-switch. */}
      {canManage ? <KillSwitchControl tripped={kill.tripped} trippedBy={kill.trippedBy} trippedAt={stamp(kill.trippedAt)} /> : null}

      {/* Armed engagements with their windows (honest live state). */}
      <Panel icon={Zap} title="Armed engagements" right={<span className="font-mono" style={{ fontSize: 11, color: armed.length ? "var(--k-amber)" : "var(--k-faint)" }}>{armed.length} live</span>}>
        {armed.length === 0 ? (
          <div className="px-4 py-5 font-mono" data-armed-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>
            Nothing is armed. Active testing is off until you arm an active authorization for an engagement.
          </div>
        ) : (
          armed.map((a) => (
            <div key={a.id} data-armed-row className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 10, padding: "10px 16px", borderTop: "1px solid var(--k-line)" }}>
              <div style={{ minWidth: 0, flex: "1 1 320px" }}>
                <span style={{ fontSize: 12.5, color: "var(--k-text)" }}>{a.clientName ?? "estate"}</span> <span style={{ fontSize: 10, color: "var(--k-amber)" }}>ARMED</span>
                <div style={{ fontSize: 10, color: "var(--k-faint)" }}>targets: {targets(a)} · {a.testTypes.join(", ")} · {a.environment}</div>
                <div style={{ fontSize: 10, color: "var(--k-faint)" }}>armed by {a.armedBy} · auto-disarms {stamp(a.armExpiresAt)}</div>
              </div>
              {canManage ? <DisarmButton authId={a.id} /> : null}
            </div>
          ))
        )}
      </Panel>

      {/* Every Rules of Engagement authorization and its state. */}
      <Panel icon={FileSignature} title="Rules of Engagement authorizations" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{auths.length} on record</span>}>
        {auths.length === 0 ? (
          <div className="px-4 py-6 font-mono" data-active-auth-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>
            No active-testing authorizations yet. Draft one below; a client target needs the client to e-sign and the estate to countersign, the estate owned-asset path is active immediately, and either way it must be armed before anything runs.
          </div>
        ) : (
          auths.map((a) => (
            <div key={a.id} data-active-auth-row data-status={a.status} className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "flex-start", justifyContent: "space-between", gap: 12, padding: "12px 16px", borderTop: "1px solid var(--k-line)" }}>
              <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0, flex: "1 1 360px" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                  <span style={{ fontSize: 13, color: "var(--k-text)" }}>{a.clientName ?? "estate (owned asset)"}</span>
                  <span data-active-status style={{ fontSize: 10.5, color: STATUS_TONE[a.status] ?? "var(--k-faint)" }}>{STATUS_LABEL[a.status] ?? a.status}</span>
                  <span style={{ fontSize: 10, color: "var(--k-faint)" }}>{a.engagementRef}</span>
                  <span style={{ fontSize: 10, color: a.environment === "production" ? "var(--k-red)" : "var(--k-faint)" }}>{a.environment}</span>
                </div>
                <div style={{ fontSize: 10, color: "var(--k-faint)" }}>targets: {targets(a)}</div>
                <div style={{ fontSize: 10, color: "var(--k-faint)" }}>test types: {a.testTypes.join(", ")} · intensity {a.intensity}</div>
                <div style={{ fontSize: 10, color: "var(--k-faint)" }}>window {a.startsAt.toISOString().slice(0, 10)} to {a.expiresAt.toISOString().slice(0, 10)} · drafted by {a.authorizedBy}</div>
                <div style={{ fontSize: 10, color: "var(--k-faint)" }}>
                  AUP: {a.aupProvider ? `${a.aupProvider} attested by ${a.aupAttestedBy}` : "not recorded"}
                  {a.clientSignedBy ? ` · client-signed by ${a.clientSignedBy}` : a.owned ? " · estate owned asset (no client consent)" : " · not yet client-signed"}
                  {a.countersignedBy ? ` · countersigned by ${a.countersignedBy}` : ""}
                  {a.consentVersion ? ` · consent ${a.consentVersion}` : ""}
                  {a.status === "rejected" && a.rejectedReason ? ` · rejected: ${a.rejectedReason}` : ""}
                </div>
                {a.testTypes.includes("adversary-emulation") ? (
                  <div data-instability-ack-state style={{ fontSize: 10, color: a.instabilityAck ? "var(--k-amber)" : "var(--k-red)" }}>
                    adversary emulation: {a.instabilityAck ? `instability acknowledged by ${a.instabilityAckBy}` : "instability NOT acknowledged (the gate will refuse emulation)"}
                  </div>
                ) : null}
                {a.hasExecutedAgreement ? (
                  <div style={{ fontSize: 10, marginTop: 1 }}>
                    <a data-active-executed-agreement href={`/api/active-testing/authorization/${a.id}/agreement`} style={{ color: "var(--k-blue)", display: "inline-flex", alignItems: "center", gap: 4 }}>
                      <FileSignature size={11} /> download the executed Rules of Engagement (PDF)
                    </a>
                  </div>
                ) : null}
                {canManage ? (
                  <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 5 }}>
                    {a.status === "awaiting_estate" ? (<><CountersignActiveForm authId={a.id} /><RejectActiveForm authId={a.id} /></>) : null}
                    {a.status === "awaiting_client" || a.status === "rejected" ? <ReissueActiveLinkButton authId={a.id} /> : null}
                    {a.status === "active" ? <ArmForm authId={a.id} /> : null}
                    {a.status === "armed" ? <DisarmButton authId={a.id} /> : null}
                  </div>
                ) : null}
              </div>
              {canManage && a.status !== "revoked" && a.status !== "rejected" ? <RevokeActiveButton authId={a.id} /> : null}
            </div>
          ))
        )}
        {canManage ? (
          <div style={{ borderTop: "1px solid var(--k-line)" }}>
            <div className="px-4 pt-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)" }}>Draft a Rules of Engagement authorization (the estate owned-asset path is active immediately; a client target needs the two-party signing)</div>
            <DraftActiveTestForm clients={clients} testTypes={[...ACTIVE_TEST_TYPES]} lockedClient={lockedClient} />
          </div>
        ) : null}
      </Panel>

      {/* Safe-validation probe runs and their gate decisions. Honest: a run records the gate
          decision (allowed/denied), the target, the probe type and whether it confirmed. */}
      <Panel icon={Radar} title="Safe-validation runs" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{runs.length} recent</span>}>
        <div className="px-4 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          Every non-destructive validation probe consults the gate first and runs only on ALLOWED. A confirmed probe flips its finding to confirmed live; an unconfirmable one leaves it detected, never falsely confirmed.
        </div>
        {runs.length === 0 ? (
          <div className="px-4 py-5 font-mono" data-validation-runs-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>No validation runs yet.</div>
        ) : (
          runs.map((r) => {
            const after = (r.after ?? {}) as Record<string, unknown>;
            const verb = r.action.replace("active-test.", "");
            const tone = r.action.includes("validated") ? "var(--k-amber)" : r.action.includes("skipped") || r.action.includes("aborted") ? "var(--k-faint)" : r.action.includes("ran") ? "var(--k-green)" : "var(--k-sub)";
            return (
              <div key={r.id} data-validation-run className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10, padding: "9px 16px", borderTop: "1px solid var(--k-line)", fontSize: 11 }}>
                <span style={{ color: tone, flex: "1 1 220px" }}>{verb}{after.target ? ` · ${String(after.target)}` : ""}{after.confirmed != null ? (after.confirmed ? " · confirmed live" : " · not confirmed") : ""}</span>
                <span style={{ color: "var(--k-faint)" }}>{after.reason ? String(after.reason).slice(0, 60) : after.probeMethod ? String(after.probeMethod) : ""}</span>
                <span style={{ color: "var(--k-faint)" }}>{relativeTime(r.createdAt)}</span>
              </div>
            );
          })
        )}
      </Panel>

      {/* Credential and access validation attempts. Lockout-aware and gated: every attempt consults
          the gate first and runs only on ALLOWED, stays well under the lockout threshold, and aborts
          on the kill-switch. A confirmed credential reads "accepted" with only the credential KIND,
          a masked account hint and a fingerprint; the secret itself is never stored or shown here. */}
      <Panel icon={KeyRound} title="Credential and access validation runs" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{credRuns.length} recent</span>}>
        <div className="px-4 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          The first offensive capability, deliberately the most constrained. It tests whether a weak, default or reused credential is accepted, or a documented access control can be bypassed, on an authorized target only. It is lockout-aware (it stays well under the lockout threshold, per account, so a real account is never locked) and non-destructive. A credential is reported accepted only when an attempt confirmed it. The secret is never stored or shown; only its fingerprint is kept, and the recommendation is to rotate it immediately.
        </div>
        {credRuns.length === 0 ? (
          <div className="px-4 py-5 font-mono" data-credential-runs-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>No credential or access validation runs yet.</div>
        ) : (
          credRuns.map((r) => {
            const after = (r.after ?? {}) as Record<string, unknown>;
            const verb = r.action.replace("active-test.", "");
            const confirmed = r.action.includes("confirmed");
            const accepted = after.accepted === true || after.reachable === true;
            const tone = confirmed ? "var(--k-red)" : r.action.includes("aborted") || r.action.includes("skipped") || r.action.includes("backoff") ? "var(--k-faint)" : accepted ? "var(--k-red)" : "var(--k-sub)";
            const detail = [after.kind ? String(after.kind) : null, after.account ? String(after.account) : null, after.path ? String(after.path) : null, after.credentialFingerprint ? String(after.credentialFingerprint) : null].filter(Boolean).join(" · ");
            return (
              <div key={r.id} data-credential-run className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10, padding: "9px 16px", borderTop: "1px solid var(--k-line)", fontSize: 11 }}>
                <span style={{ color: tone, flex: "1 1 240px" }}>{verb}{after.target ? ` · ${String(after.target)}` : ""}{after.accepted != null ? (after.accepted ? " · accepted" : " · rejected") : ""}{after.reachable != null ? (after.reachable ? " · reachable" : " · denied") : ""}</span>
                <span style={{ color: "var(--k-faint)" }}>{detail.slice(0, 70)}</span>
                <span style={{ color: "var(--k-faint)" }}>{relativeTime(r.createdAt)}</span>
              </div>
            );
          })
        )}
      </Panel>

      {/* Attack-path validation runs. This adds no new offense: it composes the gated reachability
          and credential/access validators into a chain, each hop individually gated. Every hop
          consults the gate first and runs only on ALLOWED; the path stops dead at the authorization
          boundary and never crosses it; the kill-switch aborts mid-path. A path reads confirmed only
          when every hop validated, else partial or blocked with how far it got. No secret here. */}
      <Panel icon={Route} title="Attack-path validation runs" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{pathRuns.length} recent</span>}>
        <div className="px-4 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          Argus proposes a path over exposures already confirmed across Layers 1 to 3; the engine walks it hop by hop, validating each hop with the existing gated validator for that hop type. Every hop is individually gated, the path stops at the authorization boundary and never reaches an unauthorized target, and a path is confirmed traversable only when every hop validated (otherwise it records exactly how far it got). No secret ever appears in a path run.
        </div>
        {pathRuns.length === 0 ? (
          <div className="px-4 py-5 font-mono" data-path-runs-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>No attack-path validation runs yet.</div>
        ) : (
          pathRuns.map((r) => {
            const after = (r.after ?? {}) as Record<string, unknown>;
            const verb = r.action.replace("active-test.path.", "");
            const tone = r.action.includes("confirmed") ? "var(--k-red)" : r.action.includes("blocked") || r.action.includes("aborted") || r.action.includes("skipped") ? "var(--k-faint)" : r.action.includes("hop") ? "var(--k-green)" : "var(--k-amber)";
            const detail = [after.endTarget ? `reaches ${String(after.endTarget)}` : after.target ? String(after.target) : null, after.reachedHops != null ? `${String(after.reachedHops)} hop(s)` : null, after.hopType ? String(after.hopType) : null, after.reason ? String(after.reason).slice(0, 50) : null].filter(Boolean).join(" · ");
            return (
              <div key={r.id} data-path-run className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10, padding: "9px 16px", borderTop: "1px solid var(--k-line)", fontSize: 11 }}>
                <span style={{ color: tone, flex: "1 1 240px" }}>{verb}{after.scopeBoundary ? " · stopped at scope boundary" : ""}</span>
                <span style={{ color: "var(--k-faint)" }}>{detail.slice(0, 80)}</span>
                <span style={{ color: "var(--k-faint)" }}>{relativeTime(r.createdAt)}</span>
              </div>
            );
          })
        )}
      </Panel>

      {/* Adversary emulation, operator-only. Argus PLANS; a SEPARATE injected emulation engine
          EXECUTES, gated per step, staging-only, benign-proof-only, contained. This surface runs
          nothing: it shows the grounded plan, the per-step gate decision previews, the
          instability-ack state, the honest per-step status and the cleanup records. The prominent
          global kill-switch above governs it. */}
      {showEmulation ? (
        <Panel icon={Bug} title="Adversary emulation (ATT&CK, staging only)" right={<span className="font-mono" style={{ fontSize: 11, color: emuAcked ? "var(--k-amber)" : "var(--k-faint)" }}>{emuAcked ? "instability acknowledged" : "instability ack required"}</span>}>
          <div className="px-4 py-3 font-mono" data-emulation-panel style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
            Argus proposes an ordered, ATT&amp;CK-mapped plan over confirmed exposures (technique references only, never an implementation). A separate established emulation engine executes it, gated PER STEP: staging only (refused on production even with production authorization), an instability acknowledgment required on the signed scope, the kill-switch re-checked before every step, benign-proof-only and contained, with any benign marker cleaned up. This surface runs nothing; it is the cage. No offensive content lives in this product.
          </div>
          {emuPlans.length === 0 ? (
            <div className="px-4 py-5 font-mono" data-emulation-plan-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>No emulation plan: there is no confirmed exposure that maps to an ATT&amp;CK technique yet. Nothing is proposed rather than a fabricated plan.</div>
          ) : (
            <>
              <div className="px-4 pt-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)" }}>Proposed plan (grounded, walks nothing)</div>
              {emuStepGates.map(({ step, gate }, i) => (
                <div key={`${step.findingId}:${i}`} data-emulation-step className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10, padding: "9px 16px", borderTop: "1px solid var(--k-line)", fontSize: 11 }}>
                  <span style={{ color: "var(--k-cyan)", minWidth: 60 }}>{step.technique.techniqueId}</span>
                  <span style={{ color: "var(--k-text)", flex: "1 1 220px" }}>{step.technique.name} · {step.technique.tactic}{step.emerging ? " · emerging" : ""}</span>
                  <span style={{ color: "var(--k-faint)" }}>{step.target}</span>
                  <span data-emulation-gate={gate.allowed ? "allowed" : "denied"} style={{ color: gate.allowed ? "var(--k-amber)" : "var(--k-faint)" }} title={gate.allowed ? "" : gate.reason}>{gate.allowed ? "gate: allowed (arm to run via the engine)" : "gate: authorize to run"}</span>
                  {step.actors && step.actors.length ? (
                    <span data-emulation-actor style={{ flexBasis: "100%", color: "var(--k-amber)", fontSize: 10, lineHeight: 1.5 }}>
                      actor: {step.actors.map((ac) => ac.name).join(", ")} · {step.actors[0].reason} · maps to the confirmed exposure {step.findingId}
                    </span>
                  ) : null}
                </div>
              ))}
            </>
          )}
          <div className="px-4 pt-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>Recent emulation runs (per-step status and cleanup)</div>
          {emuRuns.length === 0 ? (
            <div className="px-4 py-5 font-mono" data-emulation-runs-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>No emulation runs yet.</div>
          ) : (
            emuRuns.map((r) => {
              const after = (r.after ?? {}) as Record<string, unknown>;
              const verb = r.action.replace("active-test.emulation.", "");
              const tone = r.action.includes("proof") ? "var(--k-amber)" : r.action.includes("rejected") || r.action.includes("blocked") || r.action.includes("aborted") ? "var(--k-faint)" : r.action.includes("cleanup") ? "var(--k-green)" : "var(--k-sub)";
              const detail = [after.techniqueId ? String(after.techniqueId) : null, after.target ? String(after.target) : null, after.detectionGap ? `gap: ${String(after.detectionGap).slice(0, 50)}` : after.reason ? String(after.reason).slice(0, 50) : null].filter(Boolean).join(" · ");
              return (
                <div key={r.id} data-emulation-run className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10, padding: "9px 16px", borderTop: "1px solid var(--k-line)", fontSize: 11 }}>
                  <span style={{ color: tone, flex: "1 1 240px" }}>{verb}</span>
                  <span style={{ color: "var(--k-faint)" }}>{detail.slice(0, 80)}</span>
                  <span style={{ color: "var(--k-faint)" }}>{relativeTime(r.createdAt)}</span>
                </div>
              );
            })
          )}
        </Panel>
      ) : null}

      {/* Exploit validation, operator-only. Confirms an already-found outdated/known-vuln component is
          genuinely exploitable (a real risk, not a false positive), proven with the most contained
          benign marker. Same harder gate as emulation: staging only (refused on production even with
          production authorization), instability-ack required, kill-switch before every detonation,
          benign-proof-only and contained. This surface runs nothing; no exploit lives in the product. */}
      {showEmulation ? (
        <Panel icon={PackageOpen} title="Exploit validation (outdated components, staging only)" right={<span className="font-mono" style={{ fontSize: 11, color: emuAcked ? "var(--k-amber)" : "var(--k-faint)" }}>{emuAcked ? "instability acknowledged" : "instability ack required"}</span>}>
          <div className="px-4 py-3 font-mono" data-exploit-panel style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
            Argus ranks which already-found outdated or known-vulnerable components are worth validating (component and CVE references only, never an exploit). A separate established exploit-validation engine confirms whether they are genuinely exploitable, gated PER TARGET: staging only, instability acknowledged, kill-switch re-checked before every detonation, benign-proof-only and contained (no compromise, persistence, exfiltration, foothold or lateral movement), with any benign marker cleaned up. The value is defensive: this risk is real, fix it. This surface runs nothing; no exploit content lives in this product.
          </div>
          {exploitItems.length === 0 ? (
            <div className="px-4 py-5 font-mono" data-exploit-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>No exploit validation proposed: there is no found outdated or known-vulnerable component with a concrete component or CVE reference yet.</div>
          ) : (
            <>
              <div className="px-4 pt-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)" }}>Proposed validations (grounded, walks nothing)</div>
              {exploitGates.map(({ item, gate }, i) => (
                <div key={`${item.findingId}:${i}`} data-exploit-item className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10, padding: "9px 16px", borderTop: "1px solid var(--k-line)", fontSize: 11 }}>
                  <span style={{ color: "var(--k-cyan)", minWidth: 90 }}>{item.cveId ?? "component"}</span>
                  <span style={{ color: "var(--k-text)", flex: "1 1 220px" }}>{item.component ?? item.title}{item.emerging ? " · externally active" : ""}</span>
                  <span style={{ color: "var(--k-faint)" }}>{item.target || "no target"}</span>
                  <span data-exploit-gate={gate.allowed ? "allowed" : "denied"} style={{ color: gate.allowed ? "var(--k-amber)" : "var(--k-faint)" }} title={gate.allowed ? "" : gate.reason}>{gate.allowed ? "gate: allowed (arm to run via the engine)" : "gate: authorize to run"}</span>
                </div>
              ))}
            </>
          )}
          <div className="px-4 pt-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>Recent exploit-validation runs (per-target status and cleanup)</div>
          {exploitRuns.length === 0 ? (
            <div className="px-4 py-5 font-mono" data-exploit-runs-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>No exploit-validation runs yet.</div>
          ) : (
            exploitRuns.map((r) => {
              const after = (r.after ?? {}) as Record<string, unknown>;
              const verb = r.action.replace("active-test.exploit.", "");
              const tone = r.action.includes("confirmed") ? "var(--k-red)" : r.action.includes("rejected") || r.action.includes("blocked") || r.action.includes("aborted") ? "var(--k-faint)" : r.action.includes("cleanup") ? "var(--k-green)" : "var(--k-sub)";
              const detail = [after.cveId ? String(after.cveId) : null, after.component ? String(after.component) : null, after.target ? String(after.target) : null, after.reason ? String(after.reason).slice(0, 50) : null].filter(Boolean).join(" · ");
              return (
                <div key={r.id} data-exploit-run className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10, padding: "9px 16px", borderTop: "1px solid var(--k-line)", fontSize: 11 }}>
                  <span style={{ color: tone, flex: "1 1 240px" }}>{verb}</span>
                  <span style={{ color: "var(--k-faint)" }}>{detail.slice(0, 80)}</span>
                  <span style={{ color: "var(--k-faint)" }}>{relativeTime(r.createdAt)}</span>
                </div>
              );
            })
          )}
        </Panel>
      ) : null}

      <Panel icon={ScrollText} title="Active-testing audit trail" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{audit.length} recent</span>}>
        {audit.length === 0 ? (
          <div className="px-4 py-6 font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>No active-testing activity yet.</div>
        ) : (
          audit.map((a) => (
            <div key={a.id} data-active-audit className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10, padding: "9px 16px", borderTop: "1px solid var(--k-line)", fontSize: 11 }}>
              <span style={{ color: a.action.includes("denied") ? "var(--k-faint)" : a.action.includes("allowed") ? "var(--k-green)" : a.action.includes("killswitch") ? "var(--k-red)" : "var(--k-text)", flex: "1 1 240px" }}>{a.action.replace("active-test.", "")}</span>
              <span style={{ color: "var(--k-faint)" }}>{a.actorType}</span>
              <span style={{ color: "var(--k-faint)" }}>{relativeTime(a.createdAt)}</span>
            </div>
          ))
        )}
      </Panel>
    </div>
  );
}
