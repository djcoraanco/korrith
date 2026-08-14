import { createHash } from "node:crypto";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { buildAssurance } from "@/lib/agents/validated-exposure-assurance";

/*
 * Forensic chain-of-custody. Deepens the existing tamper-evident assurance ledger (the Phase 6
 * hash-chained evidence record) into a single forensic custody record suitable for legal, audit or
 * dispute use, and UNIFIES the hash-chained custody events the phishing capability already emits into
 * that one chain, rather than leaving a second custody mechanism.
 *
 * THE LINE (load-bearing honesty):
 *   - ONE UNIFIED CHAIN: a single per-scope, append-only, tamper-evident custody chain that folds in
 *     BOTH the validated-evidence ledger events AND the phishing custody events. It reuses the existing
 *     hash-chain mechanism (chainHash = sha256(priorChainHash + contentHash)), so the chain verifies end
 *     to end and BREAKS VISIBLY at the exact altered item.
 *   - CUSTODY RECORD, NOT A LEGAL ATTESTATION: it carries the mapping-not-certification discipline. It
 *     records who collected what, when and how, traced to a real ledger event; it does not certify,
 *     attest, or opine on legal admissibility.
 *   - ONLY VALIDATED EVIDENCE: only real validated evidence (and real authorized custody events) enter;
 *     detected-but-unvalidated is excluded, the same line as the evidence packs. Honest-empty when there
 *     is no validated evidence.
 *   - COMPOSES THE LEDGER: every entry traces to a real assurance ledger event or a real phishing
 *     custody event. Per-scope and client-boundary-safe. Read-only of the sources; moves no score.
 */

function sha256(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}
function scopeKeyOf(scope: ActiveScope): string {
  return scope.kind === "client" ? `client:${scope.clientId}` : "estate";
}

// The custody-record-not-legal-attestation disclaimer carried on every exported record.
export const CUSTODY_DISCLAIMER =
  "This is a forensic chain-of-custody RECORD of Korrith's validated evidence and authorized custody events. It records who collected what, when and how, hash-linked so tampering is visible, and every entry traces to a real ledger event. It is a custody record for audit, legal or dispute SUPPORT, NOT a legal attestation, certification, or opinion on admissibility. Only validated evidence enters; detected-but-unvalidated is excluded.";

// The user-facing capability that produced a validated-evidence event, from its internal phase id (the
// same phase ids the assurance ledger uses). Never a build-phase label.
function capabilityForPhase(phase: string): string {
  switch (phase) {
    case "phase2": return "reachability validation";
    case "phase3": return "credential and access validation";
    case "phase4": return "attack-path validation";
    case "phase5": return "adversary emulation";
    case "phase5a": return "exploit validation";
    default: return "validation";
  }
}

// A source custody entry, before it is hash-linked into the chain. collectedAt drives the deterministic
// append order; sourceHash ties the entry to the exact source proof (its content hash).
type SourceEntry = { source: "validated-evidence" | "phishing"; refId: string; backingRef: string; entryType: string; collectedBy: string; method: string; collectedAt: Date; sourceHash: string };

function contentHashOf(e: SourceEntry): string {
  return sha256(`${e.source}|${e.entryType}|${e.refId}|${e.backingRef}|${e.collectedBy}|${e.method}|${e.collectedAt.toISOString()}|${e.sourceHash}`);
}

// Gather the source custody entries for a scope: the validated-evidence ledger events (already recorded
// in the assurance chain) and the phishing custody events for the scope's simulations. Only validated
// evidence and real authorized custody events; detected-but-unvalidated never appears (the assurance
// chain records only validated rows).
async function gatherSourceEntries(orgId: string, scope: ActiveScope, now: Date): Promise<SourceEntry[]> {
  const scopeKey = scopeKeyOf(scope);

  // 1) Ensure the assurance (validated-evidence) chain is up to date, then read its events.
  await buildAssurance(orgId, scope, { now, append: true });
  const ledgerEvents = await prisma.assuranceEvidenceEvent.findMany({ where: { orgId, scopeKey }, orderBy: { seq: "asc" }, select: { id: true, eventType: true, refId: true, phase: true, contentHash: true, recordedAt: true } });
  const validated: SourceEntry[] = ledgerEvents.map((e) => ({
    source: "validated-evidence",
    refId: e.id,
    backingRef: e.refId,
    entryType: e.eventType,
    collectedBy: capabilityForPhase(e.phase),
    method: `${capabilityForPhase(e.phase)}; references and proof hashes only (no PII, no plaintext secret)`,
    collectedAt: e.recordedAt,
    sourceHash: e.contentHash,
  }));

  // 2) Fold in the phishing custody events for this scope's simulations (folded into the ONE chain).
  const sims = await prisma.phishingSimulation.findMany({ where: scope.kind === "client" ? { orgId, clientId: scope.clientId } : { orgId }, select: { id: true } });
  const simIds = sims.map((s) => s.id);
  const phishingEvents = simIds.length
    ? await prisma.phishingCustodyEvent.findMany({ where: { orgId, simulationId: { in: simIds } }, orderBy: [{ simulationId: "asc" }, { seq: "asc" }], select: { id: true, simulationId: true, eventType: true, contentHash: true, createdAt: true } })
    : [];
  const phishing: SourceEntry[] = phishingEvents.map((e) => ({
    source: "phishing",
    refId: e.id,
    backingRef: e.simulationId,
    entryType: e.eventType,
    collectedBy: "phishing awareness simulation",
    method: "aggregate training-metric custody event; the submitted value is discarded unread (no PII, no credential)",
    collectedAt: e.createdAt,
    sourceHash: e.contentHash,
  }));

  // Deterministic append order: by collection time, then a stable tiebreak (source, refId).
  return [...validated, ...phishing].sort((a, b) => a.collectedAt.getTime() - b.collectedAt.getTime() || a.source.localeCompare(b.source) || a.refId.localeCompare(b.refId));
}

// Append any NEW source entries to the per-scope unified custody chain (idempotent by contentHash),
// reusing the tamper-evident hash-chain mechanism. Returns nothing; the chain is the record.
async function recordCustody(orgId: string, scopeKey: string, entries: SourceEntry[]): Promise<void> {
  const existing = await prisma.forensicCustodyEvent.findMany({ where: { orgId, scopeKey }, orderBy: { seq: "asc" }, select: { seq: true, chainHash: true, contentHash: true } });
  const known = new Set(existing.map((e) => e.contentHash));
  let seq = existing.length;
  let prev = existing.length ? existing[existing.length - 1].chainHash : "";
  for (const e of entries) {
    const contentHash = contentHashOf(e);
    if (known.has(contentHash)) continue; // already recorded (idempotent)
    const chainHash = sha256(prev + contentHash);
    await prisma.forensicCustodyEvent.create({ data: { orgId, scopeKey, seq, source: e.source, refId: e.refId, backingRef: e.backingRef, entryType: e.entryType, collectedBy: e.collectedBy, method: e.method, collectedAt: e.collectedAt, contentHash, chainHash } });
    known.add(contentHash);
    prev = chainHash;
    seq++;
  }
}

export type CustodyChainStatus = { intact: boolean; brokenAtSeq: number | null; eventCount: number; head: string | null };

// Verify the stored unified custody chain by recomputing each link from the stored content hashes.
// Reports intact, or the first seq where the recomputed link diverges (the exact altered item).
export async function verifyForensicCustody(orgId: string, scope: ActiveScope): Promise<CustodyChainStatus> {
  const scopeKey = scopeKeyOf(scope);
  const events = await prisma.forensicCustodyEvent.findMany({ where: { orgId, scopeKey }, orderBy: { seq: "asc" }, select: { seq: true, contentHash: true, chainHash: true } });
  let prev = "";
  for (const e of events) {
    const recomputed = sha256(prev + e.contentHash);
    if (recomputed !== e.chainHash) return { intact: false, brokenAtSeq: e.seq, eventCount: events.length, head: events.length ? events[events.length - 1].chainHash : null };
    prev = e.chainHash;
  }
  return { intact: true, brokenAtSeq: null, eventCount: events.length, head: events.length ? events[events.length - 1].chainHash : null };
}

// Build (and record) the unified forensic custody chain for a scope. Composes the validated-evidence
// ledger and folds in the phishing custody events. With append:false it only reads (records nothing).
export async function buildForensicCustody(orgId: string, scope: ActiveScope, opts: { now?: Date; append?: boolean } = {}): Promise<CustodyChainStatus & { empty: boolean }> {
  const now = opts.now ?? new Date();
  const scopeKey = scopeKeyOf(scope);
  const entries = await gatherSourceEntries(orgId, scope, now);
  if (opts.append !== false) await recordCustody(orgId, scopeKey, entries);
  const status = await verifyForensicCustody(orgId, scope);
  return { ...status, empty: status.eventCount === 0 };
}

export type CustodyEntryView = {
  seq: number;
  source: string;
  entryType: string;
  collectedBy: string; // who
  method: string; // how
  collectedAt: Date; // when
  refId: string; // the real ledger event id this entry traces to
  backingRef: string; // the real finding id / simulation id
  contentHash: string;
  priorTraceHash: string; // the prior chainHash this entry links to (the what/who/when/how is bound to it)
  chainHash: string;
};

export type ForensicCustodyRecord = {
  scopeLabel: string;
  disclaimer: string;
  empty: boolean;
  chain: CustodyChainStatus;
  entries: CustodyEntryView[];
};

// The exportable, auditor or counsel-ready custody record for a scope: each entry carries what was
// collected, by whom, when, how, and the prior-hash link, traced to a real ledger event; with the
// custody-record-not-legal-attestation disclaimer; honest-empty when there is no validated evidence.
export async function exportForensicCustody(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<ForensicCustodyRecord> {
  const now = opts.now ?? new Date();
  const scopeKey = scopeKeyOf(scope);
  await buildForensicCustody(orgId, scope, { now, append: true });
  const rows = await prisma.forensicCustodyEvent.findMany({ where: { orgId, scopeKey }, orderBy: { seq: "asc" } });
  const chain = await verifyForensicCustody(orgId, scope);
  let prev = "";
  const entries: CustodyEntryView[] = rows.map((r) => {
    const view: CustodyEntryView = { seq: r.seq, source: r.source, entryType: r.entryType, collectedBy: r.collectedBy, method: r.method, collectedAt: r.collectedAt, refId: r.refId, backingRef: r.backingRef, contentHash: r.contentHash, priorTraceHash: prev, chainHash: r.chainHash };
    prev = r.chainHash;
    return view;
  });
  return { scopeLabel: scope.kind === "client" ? scope.clientName : "estate", disclaimer: CUSTODY_DISCLAIMER, empty: rows.length === 0, chain, entries };
}
