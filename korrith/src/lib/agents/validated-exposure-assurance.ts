import { createHash } from "node:crypto";

import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { buildExposureGraph } from "@/lib/exposure-graph";
import { optimizeRemediation } from "@/lib/argus/remediation";
import { isSecurityFinding } from "@/lib/cyber";

/*
 * Layer 3 Phase 6: Validated-Exposure Assurance and Reporting. THE SAFE CLOSER.
 *
 * This builds NO offensive capability and runs NO active test: no engine, no provider, no gate,
 * nothing armed. It only READS the outputs of Phases 2 to 5b (the confirmed_live and
 * emulated_benign_proof validation findings and their evidence), the honest resolution loop, the
 * exposure graph and the min fix set, the compliance mapping and the audit log, and CONSOLIDATES them
 * into audit-grade assurance evidence: the validated-exposure ledger, the closed find -> validate ->
 * remediate -> re-validate -> prove loop, the prioritized-by-validated-risk remediation, a
 * tamper-evident hash-chained evidence record, and a compliance-grade evidence mapping.
 *
 * LOAD-BEARING HONESTY: "proven exploitable" ONLY when a validation actually confirmed it (detected-
 * but-unvalidated is kept clearly separate and never shown as proven); "proven-closed" ONLY when a
 * LATER validation or sweep observed the exposure absent or blocked, citing that re-validation as
 * proof (a silent agent or an unavailable capability is honest-unavailable, never proven-closed; a
 * previously-closed exposure seen again flips to re-open). Every assurance statement traces to a real
 * validation finding (derivedFrom / refId). No PII, no plaintext secret: references and hashes only.
 * Client-boundary-safe: a client sees only its own validated exposures, exactly as the reports scope.
 */

export const VALIDATED_STATUSES = ["confirmed_live", "emulated_benign_proof"] as const;

function sha256(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}

function scopeKeyOf(scope: ActiveScope): string {
  return scope.kind === "client" ? `client:${scope.clientId}` : "estate";
}

function obj(v: unknown): Record<string, unknown> {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

// The validation phase that produced a finding, from its evidence probeType. References only.
type PhaseInfo = { phase: string; label: string; proven: string };
function phaseOf(ev: Record<string, unknown>, title: string): PhaseInfo {
  // The label is the user-facing CAPABILITY name (never a build-phase label); the phase key is the
  // internal id the compliance mapping reasons over.
  const p = String(ev.probeType ?? "");
  if (p === "safe-validation") return { phase: "phase2", label: "reachability validation", proven: "the exposure is live and reachable" };
  if (p === "credential-validation") {
    const kind = String(ev.kind ?? "");
    const proven = kind === "broken-access-control" || /protected resource is reachable/i.test(title) ? "a protected resource is reachable without authorization" : "a weak, default or reused credential is accepted";
    return { phase: "phase3", label: "credential and access validation", proven };
  }
  if (p === "attack-path-validation") return { phase: "phase4", label: "attack-path validation", proven: `a multi-step attack path is traversable${ev.endTarget ? ` to ${String(ev.endTarget)}` : ""}` };
  if (p === "adversary-emulation") return { phase: "phase5", label: "adversary emulation", proven: `technique ${String(ev.techniqueId ?? "")} emulated benign (detection gap)` };
  if (p === "exploit-validation") return { phase: "phase5a", label: "exploit validation of an outdated component", proven: `a known-vulnerable component${ev.cveId ? ` (${String(ev.cveId)})` : ""} is genuinely exploitable` };
  return { phase: "validated", label: "validation", proven: "validated" };
}

// A stable, non-PII proof digest for an evidence record (excludes any account, secret or email; uses
// only references and existing fingerprints/hashes).
function proofDigest(ev: Record<string, unknown>): string {
  const parts = [
    String(ev.probeType ?? ""),
    String(ev.method ?? ""),
    String(ev.observation ?? ""),
    String(ev.target ?? ""),
    String(ev.techniqueId ?? ""),
    String(ev.credentialFingerprint ?? ""),
    String(ev.kind ?? ""),
    String(ev.status ?? ""),
    String(ev.endTarget ?? ""),
  ];
  return sha256(parts.join("|"));
}

// ---- the ledger and closed-loop ---------------------------------------------------------------

export type ClosedLoopState = "proven_exploitable" | "remediated" | "proven_closed" | "re_open";

export type LedgerEntry = {
  findingId: string;
  title: string;
  severity: Severity;
  phase: string;
  phaseLabel: string;
  proven: string;
  validatedAt: Date | null;
  authorizationRef: string;
  validationStatus: string;
  actors: string[]; // Phase 5b actor attribution, when present
  state: ClosedLoopState;
};

export type ClosedLoopEntry = {
  findingId: string;
  title: string;
  severity: Severity;
  phase: string;
  state: ClosedLoopState;
  firstValidatedAt: Date | null;
  remediatedAt: Date | null;
  reValidatedAt: Date | null;
  timeToClosureDays: number | null;
  proof: string | null; // the re-validation / reopen proof reference (never fabricated)
};

export type PrioritizedItem = {
  findingId: string;
  title: string;
  severity: Severity;
  validated: boolean;
  phaseLabel: string | null;
  pathsClosed: number;
  remediation: string;
  rankScore: number;
};

export type ComplianceEvidenceRow = {
  framework: string;
  control: string;
  status: "validated" | "unavailable";
  statement: string;
  phaseLabel: string | null;
  proofHash: string | null;
};

export type EvidenceChainView = {
  scopeKey: string;
  head: string | null;
  eventCount: number;
  intact: boolean;
  brokenAtSeq: number | null;
  lastRecordedAt: Date | null;
};

export type AssuranceModel = {
  scope: "estate" | "client";
  scopeLabel: string;
  ledger: LedgerEntry[];
  detectedUnvalidatedCount: number;
  closedLoop: ClosedLoopEntry[];
  closedLoopSummary: Record<ClosedLoopState, number>;
  prioritized: PrioritizedItem[];
  compliance: ComplianceEvidenceRow[];
  chain: EvidenceChainView;
  empty: boolean;
};

const SEV_WEIGHT: Record<Severity, number> = { critical: 100, high: 70, medium: 40, low: 15, info: 5 };

type ValidatedRow = { id: string; title: string; severity: Severity; sourceAgent: string; entityType: string; entityId: string; status: string; createdAt: Date; validatedAt: Date | null; resolvedAt: Date | null; validationStatus: string | null; validationEvidence: unknown; resolutionEvidence: unknown };

async function validatedInsightsForScope(orgId: string, scope: ActiveScope): Promise<ValidatedRow[]> {
  const validated: ("confirmed_live" | "emulated_benign_proof")[] = ["confirmed_live", "emulated_benign_proof"];
  if (scope.kind === "client") {
    const sites = await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } });
    const siteIds = sites.map((s) => s.id);
    return prisma.insight.findMany({
      where: { orgId, validationStatus: { in: validated }, OR: [{ entityType: "site", entityId: { in: siteIds.length ? siteIds : ["__none__"] } }, { entityType: "client", entityId: scope.clientId }] },
      orderBy: { validatedAt: "desc" },
      select: { id: true, title: true, severity: true, sourceAgent: true, entityType: true, entityId: true, status: true, createdAt: true, validatedAt: true, resolvedAt: true, validationStatus: true, validationEvidence: true, resolutionEvidence: true },
    });
  }
  return prisma.insight.findMany({
    where: { orgId, validationStatus: { in: validated } },
    orderBy: { validatedAt: "desc" },
    select: { id: true, title: true, severity: true, sourceAgent: true, entityType: true, entityId: true, status: true, createdAt: true, validatedAt: true, resolvedAt: true, validationStatus: true, validationEvidence: true, resolutionEvidence: true },
  });
}

function closedLoopStateOf(r: ValidatedRow, reopened: boolean, remediatedInitiative: Date | null): { state: ClosedLoopState; proof: string | null; reValidatedAt: Date | null; remediatedAt: Date | null } {
  const res = obj(r.resolutionEvidence);
  const provenClosed = r.status === "resolved" && (typeof res.verifyingScanEventId === "string" && res.verifyingScanEventId.length > 0 || typeof res.supersededBy === "string" && res.supersededBy.length > 0);
  if (provenClosed) {
    const proof = typeof res.verifyingScanEventId === "string" ? `re-validated by sweep ${String(res.verifyingScanEventId).slice(0, 12)}` : `superseded by ${String(res.supersededBy)}`;
    return { state: "proven_closed", proof, reValidatedAt: r.resolvedAt, remediatedAt: remediatedInitiative };
  }
  if (reopened && (r.status === "open" || r.status === "acknowledged")) {
    return { state: "re_open", proof: "observed failing again on a later sweep (reopened)", reValidatedAt: null, remediatedAt: remediatedInitiative };
  }
  // A finding closed WITHOUT a re-validation proof (a manual close, no verifying sweep) is honestly
  // "remediated", NEVER "proven-closed". Likewise an acknowledged finding or one with a fix initiative.
  if (r.status === "resolved" || r.status === "acknowledged" || remediatedInitiative) {
    return { state: "remediated", proof: null, reValidatedAt: null, remediatedAt: remediatedInitiative ?? r.resolvedAt ?? r.validatedAt };
  }
  return { state: "proven_exploitable", proof: null, reValidatedAt: null, remediatedAt: null };
}

// ---- the tamper-evident evidence record -------------------------------------------------------

type DerivedEvent = { eventType: "validated" | "closed" | "reopened"; refId: string; phase: string; contentHash: string };

// Deterministically derive the validation/closure events from the validated rows. Each event's
// contentHash is over references and hashes only (no PII, no plaintext secret).
function deriveEvents(rows: ValidatedRow[], reopenedAt: Map<string, Date>): DerivedEvent[] {
  const events: DerivedEvent[] = [];
  // Validated events first, oldest validation first (a stable, append-friendly order).
  const byValidated = [...rows].sort((a, b) => (a.validatedAt?.getTime() ?? 0) - (b.validatedAt?.getTime() ?? 0) || a.id.localeCompare(b.id));
  for (const r of byValidated) {
    const ev = obj(r.validationEvidence);
    const { phase } = phaseOf(ev, r.title);
    const stamp = (r.validatedAt ?? r.createdAt).toISOString();
    const contentHash = sha256(`validated|${r.id}|${phase}|${stamp}|${proofDigest(ev)}`);
    events.push({ eventType: "validated", refId: r.id, phase, contentHash });
  }
  // Then closures, oldest closure first.
  const closed = rows.filter((r) => r.status === "resolved" && r.resolvedAt).sort((a, b) => (a.resolvedAt!.getTime()) - (b.resolvedAt!.getTime()));
  for (const r of closed) {
    const res = obj(r.resolutionEvidence);
    const proofRef = String(res.verifyingScanEventId ?? res.supersededBy ?? "");
    if (!proofRef) continue; // only a proven closure is recorded as a closed event
    const ev = obj(r.validationEvidence);
    const { phase } = phaseOf(ev, r.title);
    const contentHash = sha256(`closed|${r.id}|${phase}|${r.resolvedAt!.toISOString()}|${sha256(proofRef)}`);
    events.push({ eventType: "closed", refId: r.id, phase, contentHash });
  }
  // Then reopenings.
  for (const r of rows) {
    const at = reopenedAt.get(r.id);
    if (!at || !(r.status === "open" || r.status === "acknowledged")) continue;
    const ev = obj(r.validationEvidence);
    const { phase } = phaseOf(ev, r.title);
    const contentHash = sha256(`reopened|${r.id}|${phase}|${at.toISOString()}|${sha256("regressed")}`);
    events.push({ eventType: "reopened", refId: r.id, phase, contentHash });
  }
  return events;
}

// Append any NEW derived events to the per-scope append-only chain (idempotent), updating the head.
// Phase 6's OWN evidence chain; it touches nothing in Phases 2 to 5b.
async function recordEvidence(orgId: string, scopeKey: string, events: DerivedEvent[], now: Date): Promise<void> {
  const existing = await prisma.assuranceEvidenceEvent.findMany({ where: { orgId, scopeKey }, orderBy: { seq: "asc" }, select: { seq: true, chainHash: true, contentHash: true } });
  const known = new Set(existing.map((e) => e.contentHash));
  let seq = existing.length;
  let prev = existing.length ? existing[existing.length - 1].chainHash : "";
  let appended = false;
  for (const e of events) {
    if (known.has(e.contentHash)) continue; // already recorded (idempotent)
    const chainHash = sha256(prev + e.contentHash);
    await prisma.assuranceEvidenceEvent.create({ data: { orgId, scopeKey, seq, eventType: e.eventType, refId: e.refId, phase: e.phase, contentHash: e.contentHash, chainHash } });
    known.add(e.contentHash);
    prev = chainHash;
    seq++;
    appended = true;
  }
  if (appended || existing.length) {
    await prisma.assuranceChainHead.upsert({ where: { orgId_scopeKey: { orgId, scopeKey } }, create: { orgId, scopeKey, headHash: prev, eventCount: seq }, update: { headHash: prev, eventCount: seq, updatedAt: now } });
  }
}

// Verify the stored chain by recomputing each link from the stored content hashes. Reports intact or
// the first event seq where the recomputed link diverges (a tampered stored proof), and also detects a
// tampered head. Pure read; recomputes nothing offensive.
export async function verifyAssuranceChain(orgId: string, scope: ActiveScope): Promise<{ intact: boolean; brokenAtSeq: number | null; eventCount: number; head: string | null }> {
  const scopeKey = scopeKeyOf(scope);
  const events = await prisma.assuranceEvidenceEvent.findMany({ where: { orgId, scopeKey }, orderBy: { seq: "asc" }, select: { seq: true, contentHash: true, chainHash: true } });
  const headRow = await prisma.assuranceChainHead.findUnique({ where: { orgId_scopeKey: { orgId, scopeKey } }, select: { headHash: true } });
  let prev = "";
  for (const e of events) {
    const recomputed = sha256(prev + e.contentHash);
    if (recomputed !== e.chainHash) return { intact: false, brokenAtSeq: e.seq, eventCount: events.length, head: headRow?.headHash ?? null };
    prev = e.chainHash;
  }
  if (events.length && headRow && headRow.headHash !== prev) return { intact: false, brokenAtSeq: events.length - 1, eventCount: events.length, head: headRow.headHash };
  return { intact: true, brokenAtSeq: null, eventCount: events.length, head: headRow?.headHash ?? null };
}

// ---- compliance-grade evidence mapping --------------------------------------------------------

// Curated, honest mapping from a framework's validation/pentest requirement to the validation phases
// that satisfy it. A control is "validated" only when a real validated exposure of a satisfying phase
// exists; otherwise it reads honest-unavailable.
const COMPLIANCE_REQUIREMENTS: { framework: string; control: string; phases: string[]; inScope: (f: { commerce: boolean; euMarket: boolean }) => boolean }[] = [
  { framework: "PCI DSS", control: "Req 11.4 - penetration testing and validation of exploitability", phases: ["phase2", "phase3", "phase4", "phase5", "phase5a"], inScope: (f) => f.commerce },
  { framework: "SOC 2", control: "CC7.1 - detection and validation of security weaknesses", phases: ["phase4", "phase5", "phase5a", "phase3"], inScope: () => true },
  { framework: "ISO 27001", control: "A.8.8 - management of technical vulnerabilities (validated exploitability)", phases: ["phase2", "phase3", "phase4", "phase5a"], inScope: () => true },
  { framework: "ISO 27001", control: "A.5.36 - independent review (adversary emulation)", phases: ["phase5"], inScope: () => true },
  { framework: "CRA (EU CRA)", control: "Vulnerability handling - exploitability validation", phases: ["phase2", "phase3", "phase4", "phase5", "phase5a"], inScope: (f) => f.euMarket },
];

// ---- the assurance model ----------------------------------------------------------------------

// Build the audit-grade assurance model for a scope. READ-ONLY of Phases 2 to 5b; with append:true it
// also records Phase 6's own tamper-evident evidence events (the assurance act). It runs no active
// test, invokes no engine, provider or gate, and arms nothing.
export async function buildAssurance(orgId: string, scope: ActiveScope, opts: { now?: Date; append?: boolean } = {}): Promise<AssuranceModel> {
  const now = opts.now ?? new Date();
  const scopeKey = scopeKeyOf(scope);
  const scopeLabel = scope.kind === "client" ? scope.clientName : "estate";

  const rows = await validatedInsightsForScope(orgId, scope);
  const ids = rows.map((r) => r.id);

  // Reopen signals and remediation initiatives, from the real audit log and initiatives.
  const [reopenAudit, initiatives] = await Promise.all([
    ids.length ? prisma.auditEvent.findMany({ where: { orgId, action: "insight.reopened", entityId: { in: ids } }, orderBy: { createdAt: "desc" }, select: { entityId: true, createdAt: true } }) : Promise.resolve([]),
    ids.length ? prisma.initiative.findMany({ where: { orgId, insightId: { in: ids }, status: { in: ["approved", "executing", "done"] } }, select: { insightId: true, decidedAt: true, createdAt: true } }) : Promise.resolve([]),
  ]);
  const reopenedAt = new Map<string, Date>();
  for (const a of reopenAudit) if (a.entityId && !reopenedAt.has(a.entityId)) reopenedAt.set(a.entityId, a.createdAt);
  const remediatedAt = new Map<string, Date>();
  for (const i of initiatives) if (i.insightId && !remediatedAt.has(i.insightId)) remediatedAt.set(i.insightId, i.decidedAt ?? i.createdAt);

  // Ledger + closed-loop.
  const ledger: LedgerEntry[] = [];
  const closedLoop: ClosedLoopEntry[] = [];
  const closedLoopSummary: Record<ClosedLoopState, number> = { proven_exploitable: 0, remediated: 0, proven_closed: 0, re_open: 0 };
  for (const r of rows) {
    const ev = obj(r.validationEvidence);
    const info = phaseOf(ev, r.title);
    const cl = closedLoopStateOf(r, reopenedAt.has(r.id), remediatedAt.get(r.id) ?? null);
    const authId = String(ev.authorizationId ?? "");
    const authorizationRef = authId ? `authorization ${authId.slice(0, 10)}` : `gated ${info.label} (authorization on record)`;
    const actors = Array.isArray(ev.actors) ? (ev.actors as unknown[]).map((a) => String(a)) : [];
    ledger.push({ findingId: r.id, title: r.title, severity: r.severity, phase: info.phase, phaseLabel: info.label, proven: info.proven, validatedAt: r.validatedAt, authorizationRef, validationStatus: r.validationStatus ?? "", actors, state: cl.state });
    closedLoopSummary[cl.state] += 1;
    const ttc = cl.state === "proven_closed" && r.validatedAt && cl.reValidatedAt ? Math.max(0, Math.round((cl.reValidatedAt.getTime() - r.validatedAt.getTime()) / 86_400_000)) : null;
    closedLoop.push({ findingId: r.id, title: r.title, severity: r.severity, phase: info.phase, state: cl.state, firstValidatedAt: r.validatedAt, remediatedAt: cl.remediatedAt, reValidatedAt: cl.reValidatedAt, timeToClosureDays: ttc, proof: cl.proof });
  }

  // Detected-but-unvalidated, kept clearly SEPARATE and never shown as proven.
  const detectedWhere = scope.kind === "client"
    ? { orgId, validationStatus: null, status: { in: ["open", "acknowledged"] as ("open" | "acknowledged")[] }, OR: [{ entityType: "site", entityId: { in: (await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } })).map((s) => s.id) } }, { entityType: "client", entityId: scope.clientId }] }
    : { orgId, validationStatus: null, status: { in: ["open", "acknowledged"] as ("open" | "acknowledged")[] } };
  const detectedRows = await prisma.insight.findMany({ where: detectedWhere, select: { title: true, recommendation: true, sourceAgent: true, entityType: true } });
  const detectedUnvalidatedCount = detectedRows.filter((d) => isSecurityFinding(d)).length;

  // Prioritized remediation by VALIDATED risk: the min fix set, re-weighted so a confirmed-exploitable
  // / on-a-confirmed-path item ranks above a merely-detected one. Each cites the validation proof.
  const exposure = await buildExposureGraph(orgId, scope);
  const plan = optimizeRemediation(exposure);
  const validatedSet = new Set(ledger.filter((l) => l.state === "proven_exploitable" || l.state === "re_open" || l.state === "remediated").map((l) => l.findingId));
  const phaseByFinding = new Map(ledger.map((l) => [l.findingId, l.phaseLabel]));
  const prioritized: PrioritizedItem[] = plan.items.map((it) => {
    const validated = validatedSet.has(it.findingId);
    const base = SEV_WEIGHT[it.severity] + it.pathsClosed.length * 20;
    return { findingId: it.findingId, title: it.title, severity: it.severity, validated, phaseLabel: validated ? phaseByFinding.get(it.findingId) ?? null : null, pathsClosed: it.pathsClosed.length, remediation: it.remediation, rankScore: base + (validated ? 1000 : 0) };
  });
  // Validated exposures not already on a correlated path: still rank as confirmed risk to fix directly.
  for (const l of ledger) {
    if (l.state === "proven_closed") continue;
    if (prioritized.some((p) => p.findingId === l.findingId)) continue;
    prioritized.push({ findingId: l.findingId, title: l.title, severity: l.severity, validated: true, phaseLabel: l.phaseLabel, pathsClosed: 0, remediation: `Remediate the validated exposure (${l.proven}), then re-validate to prove closure.`, rankScore: SEV_WEIGHT[l.severity] + 1000 });
  }
  prioritized.sort((a, b) => b.rankScore - a.rankScore || a.findingId.localeCompare(b.findingId));

  // Record Phase 6's OWN tamper-evident evidence chain (when asked), then read it back for the view.
  if (opts.append) await recordEvidence(orgId, scopeKey, deriveEvents(rows, reopenedAt), now);
  const [chainEvents, headRow] = await Promise.all([
    prisma.assuranceEvidenceEvent.findMany({ where: { orgId, scopeKey }, orderBy: { seq: "asc" }, select: { seq: true, contentHash: true, chainHash: true, recordedAt: true } }),
    prisma.assuranceChainHead.findUnique({ where: { orgId_scopeKey: { orgId, scopeKey } }, select: { headHash: true, eventCount: true } }),
  ]);
  const verify = await verifyAssuranceChain(orgId, scope);
  const chain: EvidenceChainView = { scopeKey, head: headRow?.headHash ?? null, eventCount: chainEvents.length, intact: verify.intact, brokenAtSeq: verify.brokenAtSeq, lastRecordedAt: chainEvents.length ? chainEvents[chainEvents.length - 1].recordedAt : null };

  // Compliance-grade evidence mapping. A proof hash is the deterministic contentHash of the satisfying
  // finding's validated event (a stable reference), computed even when not yet persisted.
  const flags = await scopeFlags(orgId, scope);
  const compliance: ComplianceEvidenceRow[] = [];
  for (const req of COMPLIANCE_REQUIREMENTS) {
    if (!req.inScope(flags)) continue;
    const match = ledger.find((l) => req.phases.includes(l.phase));
    if (match) {
      const row = rows.find((r) => r.id === match.findingId)!;
      const ev = obj(row.validationEvidence);
      const stamp = (row.validatedAt ?? row.createdAt).toISOString();
      const proofHash = sha256(`validated|${row.id}|${match.phase}|${stamp}|${proofDigest(ev)}`).slice(0, 16);
      compliance.push({ framework: req.framework, control: req.control, status: "validated", statement: `Validated by ${match.phaseLabel} on ${stamp.slice(0, 10)}, proof ${proofHash}.`, phaseLabel: match.phaseLabel, proofHash });
    } else {
      compliance.push({ framework: req.framework, control: req.control, status: "unavailable", statement: "No validation performed for this requirement yet (honest-unavailable, never assumed satisfied).", phaseLabel: null, proofHash: null });
    }
  }

  return {
    scope: scope.kind,
    scopeLabel,
    ledger,
    detectedUnvalidatedCount,
    closedLoop,
    closedLoopSummary,
    prioritized: prioritized.slice(0, 20),
    compliance,
    chain,
    empty: ledger.length === 0,
  };
}

// A validated-ledger entry WITH its per-entry proof hash, for downstream consumers (the compliance
// evidence packs) that map each validated exposure to framework controls. The proof hash uses the SAME
// deterministic, PII-free formula as the assurance compliance rows, so a pack's proof matches the
// ledger's. Read-only; runs no active test and records nothing.
export type LedgerProofEntry = {
  findingId: string;
  title: string;
  severity: Severity;
  phase: string;
  phaseLabel: string;
  proven: string;
  validatedAt: Date | null;
  validationStatus: string;
  proofHash: string;
};

export async function buildAssuranceLedger(orgId: string, scope: ActiveScope): Promise<LedgerProofEntry[]> {
  const rows = await validatedInsightsForScope(orgId, scope);
  return rows.map((r) => {
    const ev = obj(r.validationEvidence);
    const info = phaseOf(ev, r.title);
    const stamp = (r.validatedAt ?? r.createdAt).toISOString();
    const proofHash = sha256(`validated|${r.id}|${info.phase}|${stamp}|${proofDigest(ev)}`).slice(0, 16);
    return { findingId: r.id, title: r.title, severity: r.severity, phase: info.phase, phaseLabel: info.label, proven: info.proven, validatedAt: r.validatedAt, validationStatus: r.validationStatus ?? "", proofHash };
  });
}

async function scopeFlags(orgId: string, scope: ActiveScope): Promise<{ commerce: boolean; euMarket: boolean }> {
  if (scope.kind === "client") {
    const c = await prisma.client.findFirst({ where: { id: scope.clientId, orgId }, select: { commerce: true, euMarket: true } });
    return { commerce: c?.commerce ?? false, euMarket: c?.euMarket ?? false };
  }
  const clients = await prisma.client.findMany({ where: { orgId }, select: { commerce: true, euMarket: true } });
  return { commerce: clients.some((c) => c.commerce), euMarket: clients.some((c) => c.euMarket) };
}

/*
 * C1 -- THREAT-DEBT BOARD (point-in-time, honest). A separate honest lens over the SAME validated-exposure
 * closed loop this module already computes: threat debt is VALIDATED findings only (proven-exploitable =
 * current debt; proven-closed = validated-resolved). detected-but-unvalidated is NEVER counted as debt
 * (detected != validated); it is carried separately so the distinction is legible.
 *
 * THE THREE-WAY HONESTY (the Q2/CBOM distinction, carried here):
 *   - a real validated count renders as a COUNT (0 = "none outstanding", a genuine honest-empty);
 *   - a dimension with NO tracking mechanism reads HONEST-UNAVAILABLE ("not tracked yet"), NEVER 0 -- 0 and
 *     unavailable are DIFFERENT claims ("none outstanding" vs "we don't track this yet") and are typed apart;
 *   - honest-empty (no validated findings at all) is distinct from both.
 * POINT-IN-TIME is honest; the OVER-TIME series is honest-unavailable: there is no per-finding lifecycle log,
 * so created/broken/net-debt over time cannot be reconstructed from derive-on-read counts -- never a fabricated
 * trend. (A future per-finding lifecycle log is the upgrade that would make the time-series honest; out of C1.)
 * SCORE-SAFE: a pure read; it moves NO posture score (the score stays Layer-1-only; this is a separate lens).
 */
export type ThreatDebtDimension = { state: "available"; count: number } | { state: "unavailable"; reason: string };
export type ThreatDebtBoard = {
  scope: "estate" | "client";
  scopeLabel: string;
  empty: boolean; // no validated findings at all -- honest-empty, distinct from an unavailable dimension
  // AVAILABLE point-in-time counts, VALIDATED findings only (from the honest-states closed loop):
  outstanding: number; // proven-exploitable: current validated debt (still open/acknowledged)
  provenClosed: number; // validated debt closed WITH a real re-proof
  remediatedUnproven: number; // resolved WITHOUT a re-proof -- an honest sub-state, NOT proven-closed
  reopened: number; // validated debt that came back (re-open)
  // EXCLUDED from debt, carried separately so "detected != validated" is legible (NEVER folded into debt):
  detectedUnvalidated: number;
  // THE THREE-WAY DIMENSIONS:
  accepted: ThreatDebtDimension; // AVAILABLE: the risk-acceptance mechanism exists (Insight "accepted" state)
  compensated: ThreatDebtDimension; // UNAVAILABLE: no compensating-control decision is tracked in the data model
  overTime: ThreatDebtDimension; // UNAVAILABLE: no per-finding lifecycle log; a trend cannot be reconstructed
};

// Point-in-time threat-debt board for a scope. Composes the validated-exposure closed loop (buildAssurance,
// read-only) + a scope-aware count of risk-accepted findings. ESTATE = counts only (no single client/finding
// crosses); CLIENT = its own counts. Read-only; moves no posture score.
export async function threatDebtForScope(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<ThreatDebtBoard> {
  const a = await buildAssurance(orgId, scope, { now: opts.now, append: false }); // read-only: never appends events
  const s = a.closedLoopSummary;

  // The risk-acceptance MECHANISM exists (Insight status "accepted" + acceptedAt), so accepted is a REAL count
  // (0 = none accepted, an honest-empty), never unavailable. Scoped like the assurance findings (site + client).
  let acceptedWhere: Record<string, unknown> = { orgId, status: "accepted" };
  if (scope.kind === "client") {
    const sites = await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } });
    const siteIds = sites.map((x) => x.id);
    acceptedWhere = { orgId, status: "accepted", OR: [{ entityType: "site", entityId: { in: siteIds.length ? siteIds : ["__none__"] } }, { entityType: "client", entityId: scope.clientId }] };
  }
  const acceptedCount = await prisma.insight.count({ where: acceptedWhere });

  return {
    scope: a.scope,
    scopeLabel: a.scopeLabel,
    empty: a.empty, // no validated findings at all
    outstanding: s.proven_exploitable,
    provenClosed: s.proven_closed,
    remediatedUnproven: s.remediated,
    reopened: s.re_open,
    detectedUnvalidated: a.detectedUnvalidatedCount, // separate; detected != validated; never debt
    accepted: { state: "available", count: acceptedCount },
    // NO compensating-control mechanism exists in the data model -> unavailable BY CONSTRUCTION (never a 0 that
    // would falsely read as "none outstanding"). "not tracked yet" is a different claim from "none".
    compensated: { state: "unavailable", reason: "no compensating-control decision is tracked in the data model; this reads not-tracked (never 0-as-progress)" },
    // NO per-finding lifecycle log -> the created/broken/net-debt time-series cannot be reconstructed honestly.
    overTime: { state: "unavailable", reason: "no per-finding lifecycle log is recorded; created/broken/net-debt over time cannot be reconstructed from derive-on-read counts (a future lifecycle log would make this available)" },
  };
}
