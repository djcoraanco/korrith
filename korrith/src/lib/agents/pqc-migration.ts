import { createHash } from "node:crypto";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { PQ_PARTNER } from "@/lib/agents/crypto-inventory";
import { buildCbom, type CbomAsset } from "@/lib/agents/cbom";

/*
 * Post-quantum migration assurance loop. Prove the vulnerable crypto, route the vulnerable subset to the
 * remediation partner, then re-prove it is fixed, with the ledger showing migration progress over time.
 * It composes the CBOM (2.2) and the assurance-loop discipline (proven-closed-only-on-re-validation).
 *
 * THE LINE (load-bearing honesty):
 *   - ASSURANCE LOOP APPLIED TO CRYPTO: a migration item closes (migrated) ONLY on a real re-proof that
 *     the asset's domain now reads a PQC-safe primitive in the LIVE inventory, with that reading stored
 *     as the proof. It NEVER closes on the handoff or a partner claim. honest-unavailable where a
 *     re-proof cannot run (no inventory signal); never asserts migrated without a re-proof.
 *   - PARTNER-ROUTING, NOT A WARRANTY: the vulnerable subset is routed to the post-quantum remediation
 *     partner under SOW and E&O, NOT a Korrith remediation and NOT a warranty. Korrith assesses and
 *     re-proves; the partner remediates. The partner is de-named in every output.
 *   - HONEST PROGRESS OVER TIME on the ledger; both profiles; client-boundary on the estate board; it
 *     moves no score.
 */

const sha = (s: string): string => createHash("sha256").update(s).digest("hex");
const scopeKeyOf = (scope: ActiveScope): string => (scope.kind === "client" ? `client:${scope.clientId}` : "estate");

// The de-named partner-routing framing, honest about the boundary. The partner is never named here (it
// is named only in the PQ_PARTNER constant's designated routing surface); this carries the SOW/E&O,
// not-a-warranty terms.
export const HANDOFF_FRAMING = `Routed to the post-quantum remediation partner ${PQ_PARTNER.terms}. This is a routing handoff, NOT a Korrith remediation and NOT a warranty: Korrith assesses and re-proves, the partner remediates. The assess-not-deploy line is never blurred.`;

// The vulnerable-crypto subset eligible for migration: the CBOM assets that are quantum-vulnerable
// (mapped to a binding PQC deadline). honest-empty when nothing is vulnerable.
export async function vulnerableSubset(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<CbomAsset[]> {
  const cbom = await buildCbom(orgId, scope, opts);
  return cbom.assets.filter((a) => a.classical && (a.pqcMigrationStatus === "deprecated-by-2030" || a.pqcMigrationStatus === "disallowed-by-2035"));
}

export type MigrationHandoff = { handoffRef: string; framing: string; terms: string; subsetCount: number; items: { domain: string; algorithm: string; statusAtRouting: string }[] };

// Route the vulnerable subset to the partner: record a migration item per vulnerable asset (status
// routed) and return the de-named, SOW/E&O-not-warranty handoff. It remediates nothing and closes
// nothing; routing is not a fix.
export async function routeMigration(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<MigrationHandoff> {
  const now = opts.now ?? new Date();
  const scopeKey = scopeKeyOf(scope);
  const subset = await vulnerableSubset(orgId, scope, { now });
  const handoffRef = `pqc-handoff:${sha(`${orgId}|${scopeKey}|${now.toISOString().slice(0, 10)}`).slice(0, 16)}`;
  for (const a of subset) {
    await prisma.pqcMigrationItem.upsert({
      where: { orgId_scopeKey_assetRef: { orgId, scopeKey, assetRef: a.ref } },
      create: { orgId, scopeKey, domain: a.domain ?? "", assetRef: a.ref, algorithm: a.algorithm, statusAtRouting: a.pqcMigrationStatus, status: "routed", handoffRef },
      update: { algorithm: a.algorithm, statusAtRouting: a.pqcMigrationStatus, handoffRef }, // re-routing never reopens a migrated item
    });
  }
  return { handoffRef, framing: HANDOFF_FRAMING, terms: PQ_PARTNER.terms, subsetCount: subset.length, items: subset.map((a) => ({ domain: a.domain ?? "", algorithm: a.algorithm, statusAtRouting: a.pqcMigrationStatus })) };
}

export type ReproveResult = { reproven: number; stillRouted: number; unavailable: number };

// Re-prove migration: for each routed item, re-read the LIVE inventory. Close it (migrated) ONLY when
// the item's domain now reads a PQC-safe primitive, storing that real reading (the posture event) as the
// proof. A domain with no current inventory signal cannot be re-proven and stays routed (honest-
// unavailable). It never closes on the handoff or a partner claim.
export async function reproveMigration(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<ReproveResult> {
  const now = opts.now ?? new Date();
  const scopeKey = scopeKeyOf(scope);
  const routed = await prisma.pqcMigrationItem.findMany({ where: { orgId, scopeKey, status: "routed" } });
  if (routed.length === 0) return { reproven: 0, stillRouted: 0, unavailable: 0 };

  const cbom = await buildCbom(orgId, scope, { now });
  // Per domain: its current assets (to check whether the item's vulnerable algorithm is gone and a
  // PQC-safe primitive is now present), and whether the domain has ANY current inventory signal.
  const assetsByDomain = new Map<string, CbomAsset[]>();
  for (const a of cbom.assets) if (a.domain) { const l = assetsByDomain.get(a.domain) ?? []; l.push(a); assetsByDomain.set(a.domain, l); }

  let reproven = 0;
  let stillRouted = 0;
  let unavailable = 0;
  for (const item of routed) {
    const domainAssets = assetsByDomain.get(item.domain);
    if (!domainAssets || domainAssets.length === 0) { unavailable++; continue; } // no current inventory signal: cannot re-prove
    const pqc = domainAssets.find((a) => a.pqcMigrationStatus === "pqc-target");
    const stillVulnerable = domainAssets.some((a) => a.algorithm.toLowerCase() === item.algorithm.toLowerCase());
    if (pqc && !stillVulnerable) {
      const ev = await latestPostureEventId(orgId, item.domain);
      await prisma.pqcMigrationItem.update({ where: { id: item.id }, data: { status: "migrated", reprovenAt: now, reproofAlgorithm: pqc.algorithm, reproofEventId: ev } });
      reproven++; // the specific vulnerable algorithm is gone and a PQC-safe primitive is present (re-proven)
    } else {
      stillRouted++; // assessed but the item is still classical: not migrated (a handoff is not a fix)
    }
  }
  return { reproven, stillRouted, unavailable };
}

async function latestPostureEventId(orgId: string, domain: string): Promise<string | null> {
  const site = await prisma.site.findFirst({ where: { orgId, domain: { name: { startsWith: domain } } }, select: { id: true } });
  if (!site) return null;
  const ev = await prisma.event.findFirst({ where: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: site.id }, orderBy: { createdAt: "desc" }, select: { id: true } });
  return ev?.id ?? null;
}

export type MigrationProgress = {
  scopeLabel: string;
  total: number;
  migrated: number;
  routed: number;
  percentMigrated: number; // 0..100
  items: { domain: string; algorithm: string; status: string; routedAt: Date; reprovenAt: Date | null; reproofAlgorithm: string | null; reproofEventId: string | null }[];
};

// The migration progress ledger for a scope, over time. Each migrated item carries its re-proof.
export async function migrationProgress(orgId: string, scope: ActiveScope): Promise<MigrationProgress> {
  const scopeKey = scopeKeyOf(scope);
  const scopeLabel = scope.kind === "client" ? scope.clientName : "estate";
  const rows = await prisma.pqcMigrationItem.findMany({ where: { orgId, scopeKey }, orderBy: { routedAt: "asc" } });
  const migrated = rows.filter((r) => r.status === "migrated").length;
  const total = rows.length;
  return {
    scopeLabel,
    total,
    migrated,
    routed: total - migrated,
    percentMigrated: total === 0 ? 0 : Math.round((migrated / total) * 100),
    items: rows.map((r) => ({ domain: r.domain, algorithm: r.algorithm, status: r.status, routedAt: r.routedAt, reprovenAt: r.reprovenAt, reproofAlgorithm: r.reproofAlgorithm, reproofEventId: r.reproofEventId })),
  };
}

export type MigrationFleetBoard = { clientCount: number; clientsWithDebt: number; totalItems: number; totalMigrated: number; portfolioPercentMigrated: number; furthestBehindCount: number; byBucket: Record<string, number> };

// The estate fleet migration-progress board: portfolio percent migrated and the distribution of how far
// clients are along, COUNTS ONLY. It leaks no single client's crypto detail (no domain, algorithm, or
// client id). Read-only; moves no score.
export async function migrationFleetBoard(orgId: string): Promise<MigrationFleetBoard> {
  const clients = await prisma.client.findMany({ where: { orgId, status: "active" }, select: { id: true, name: true } });
  const byBucket: Record<string, number> = { "no-debt": 0, "0-49%": 0, "50-99%": 0, "100%": 0 };
  let totalItems = 0;
  let totalMigrated = 0;
  let clientsWithDebt = 0;
  let furthestBehindCount = 0;
  for (const c of clients) {
    const p = await migrationProgress(orgId, { kind: "client", clientId: c.id, clientName: c.name });
    totalItems += p.total;
    totalMigrated += p.migrated;
    if (p.total === 0) { byBucket["no-debt"]++; continue; }
    clientsWithDebt++;
    if (p.percentMigrated === 100) byBucket["100%"]++;
    else if (p.percentMigrated >= 50) byBucket["50-99%"]++;
    else { byBucket["0-49%"]++; furthestBehindCount++; }
  }
  return { clientCount: clients.length, clientsWithDebt, totalItems, totalMigrated, portfolioPercentMigrated: totalItems === 0 ? 0 : Math.round((totalMigrated / totalItems) * 100), furthestBehindCount, byBucket };
}
