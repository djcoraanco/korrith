import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import { cryptoInventoryForScope } from "@/lib/agents/crypto-inventory";
import type { Scope } from "@/lib/report/model";

/*
 * The Layer 2 posture snapshot and trend. On every sweep the platform persists one
 * honest snapshot of where every Layer 2 capability stands (its found/clean/unavailable
 * state plus its open finding count). Read oldest to newest, those snapshots are the
 * Layer 2 trend, the sibling of the Layer 1 posture trend.
 *
 * Nothing is synthesised. A capability's state is derived from its real recorded scan:
 * a scan that ran (status not "unavailable") is found or clean by its open finding
 * count, and a scan that could not run is honestly unavailable, never a clean bill.
 * A scope with fewer than MIN_TREND_POINTS snapshots returns an explicit "not enough
 * history yet" state. Estate runs the loop live across all of its capabilities; a
 * client runs it on its live outside-in capabilities (the cryptographic inventory) and
 * marks the host-gated capabilities as an honest roadmap, never a fabricated state.
 */

export const LAYER2_POSTURE_EVENT = "layer2.posture";

// A Layer 2 trend needs at least two snapshots to draw a line; below this the UI and
// the report show the honest insufficient-history state. Mirrors the Layer 1 minimum.
export const MIN_L2_TREND_POINTS = 2;

type CapDef = { id: string; label: string; source: string; eventType: string };

// The Layer 2 capabilities and the scanned event each one records on a sweep.
const CAPS: CapDef[] = [
  { id: "vuln-scan", label: "Dependency vulnerabilities (SCA)", source: "vuln-scan", eventType: "sca.scanned" },
  { id: "secret-scan", label: "Secret detection", source: "secret-scan", eventType: "secret.scanned" },
  { id: "config-posture", label: "Configuration posture (CIS)", source: "config-posture", eventType: "config.scanned" },
  { id: "sbom", label: "Software inventory (SBOM)", source: "sbom", eventType: "sbom.generated" },
  { id: "sast", label: "Static analysis (SAST)", source: "sast", eventType: "code.scanned" },
  { id: "crowdsec", label: "Runtime intrusion (CrowdSec)", source: "crowdsec", eventType: "crowdsec.scanned" },
  { id: "backup-verify", label: "Off-box backup recovery", source: "backup-verify", eventType: "backup.verified" },
  { id: "identity-access", label: "Identity and access", source: "identity-access", eventType: "identity.scanned" },
  { id: "crypto-inventory", label: "Cryptographic inventory", source: "crypto-inventory", eventType: "crypto-inventory.scanned" },
  { id: "os-patch", label: "OS patch posture", source: "os-patch", eventType: "os-patch.scanned" },
  { id: "host-malware", label: "Host malware defence", source: "host-malware", eventType: "host-malware.scanned" },
];

// An honest per-capability Layer 2 state:
//   found       - a scan ran and there are open findings
//   clean       - a scan ran and found nothing open
//   unavailable - the scan could not run (no clean bill implied)
//   roadmap     - the capability is host-gated and not yet wired for this scope (a
//                 client's host-internal capabilities until its host agent connects)
// The set of Layer 2 capability source agents, for callers that need to recognise a
// Layer 2 finding (e.g. the remediation roadmap in the report).
export const LAYER2_SOURCES: ReadonlySet<string> = new Set(CAPS.map((c) => c.source));

export type Layer2CapState = "found" | "clean" | "unavailable" | "roadmap";
export type Layer2CapSnapshot = { id: string; label: string; state: Layer2CapState; openFindings: number };

export type Layer2Snapshot = {
  capabilities: Layer2CapSnapshot[];
  found: number;
  clean: number;
  unavailable: number;
  roadmap: number;
  covered: number; // found + clean: capabilities a scan actually ran for
  openFindings: number;
};

function entityFor(orgId: string, scope: Scope): { entityType: string; entityId: string } {
  return scope.kind === "client"
    ? { entityType: "client", entityId: scope.clientId }
    : { entityType: "platform", entityId: orgId };
}

// Build the current Layer 2 snapshot for a scope from the real recorded scans and the
// open finding counts. Estate reads all capabilities (platform-scoped); a client reads
// its live outside-in cryptographic inventory and reports the host-gated capabilities
// as an honest roadmap.
export async function layer2Snapshot(orgId: string, scope: Scope): Promise<Layer2Snapshot> {
  const { entityType, entityId } = entityFor(orgId, scope);

  // Open Layer 2 finding counts per source agent for this scope, in one grouped read.
  const counts = await prisma.insight.groupBy({
    by: ["sourceAgent"],
    where: { orgId, entityType, entityId, status: { in: ["open", "acknowledged"] }, sourceAgent: { in: CAPS.map((c) => c.source) } },
    _count: { _all: true },
  });
  const openBySource = new Map<string, number>();
  for (const c of counts) if (c.sourceAgent) openBySource.set(c.sourceAgent, c._count._all);

  const capabilities: Layer2CapSnapshot[] = [];

  for (const cap of CAPS) {
    const open = openBySource.get(cap.source) ?? 0;

    // A client's host-internal capabilities are not yet wired outside-in: the only
    // live outside-in Layer 2 capability for a client is the cryptographic inventory.
    if (scope.kind === "client" && cap.id !== "crypto-inventory") {
      capabilities.push({ id: cap.id, label: cap.label, state: "roadmap", openFindings: 0 });
      continue;
    }

    if (scope.kind === "client" && cap.id === "crypto-inventory") {
      // The cryptographic inventory is live outside-in for a client (transport, certs,
      // quantum exposure). Compute its honest state on demand from the live read.
      const inv = await cryptoInventoryForScope(orgId, { kind: "client", clientId: scope.clientId, clientName: scope.clientName });
      const state: Layer2CapState = inv.status === "unavailable" ? "unavailable" : inv.findings.length > 0 ? "found" : "clean";
      capabilities.push({ id: cap.id, label: cap.label, state, openFindings: inv.findings.length });
      continue;
    }

    // Estate: read the latest recorded scan for the capability and derive its state.
    const ev = await prisma.event.findFirst({
      where: { orgId, source: cap.source, type: cap.eventType, entityType, entityId },
      orderBy: { createdAt: "desc" },
      select: { payload: true },
    });
    if (!ev) {
      // No scan has ever run for this capability on this scope: an honest roadmap, not
      // a fabricated clean or unavailable.
      capabilities.push({ id: cap.id, label: cap.label, state: "roadmap", openFindings: open });
      continue;
    }
    const status = String((ev.payload as Record<string, unknown> | null)?.status ?? "");
    const ran = status !== "" && status !== "unavailable";
    const state: Layer2CapState = !ran ? "unavailable" : open > 0 ? "found" : "clean";
    capabilities.push({ id: cap.id, label: cap.label, state, openFindings: open });
  }

  const found = capabilities.filter((c) => c.state === "found").length;
  const clean = capabilities.filter((c) => c.state === "clean").length;
  const unavailable = capabilities.filter((c) => c.state === "unavailable").length;
  const roadmap = capabilities.filter((c) => c.state === "roadmap").length;
  const openFindings = capabilities.reduce((n, c) => n + c.openFindings, 0);
  return { capabilities, found, clean, unavailable, roadmap, covered: found + clean, openFindings };
}

// Persist the current Layer 2 snapshot as a sweep event, so Layer 2 posture trends
// over time exactly like Layer 1. Best effort: never throws into the sweep.
export async function recordLayer2Posture(orgId: string, scope: Scope): Promise<void> {
  try {
    const snap = await layer2Snapshot(orgId, scope);
    const { entityType, entityId } = entityFor(orgId, scope);
    await recordEvent({
      orgId,
      source: "layer2-posture",
      type: LAYER2_POSTURE_EVENT,
      severity: "info",
      entityType,
      entityId,
      payload: {
        found: snap.found,
        clean: snap.clean,
        unavailable: snap.unavailable,
        roadmap: snap.roadmap,
        covered: snap.covered,
        openFindings: snap.openFindings,
        capabilities: snap.capabilities,
      },
    });
  } catch {
    // a snapshot failure never breaks the sweep
  }
}

export type Layer2TrendPoint = {
  at: Date;
  found: number;
  clean: number;
  unavailable: number;
  roadmap: number;
  covered: number;
  openFindings: number;
};

export type Layer2Trend = {
  points: Layer2TrendPoint[]; // oldest -> newest
  enough: boolean; // at least MIN_L2_TREND_POINTS snapshots to plot a trend
  latest: Layer2TrendPoint | null;
  previous: Layer2TrendPoint | null;
};

// The Layer 2 posture trend for a scope: the real persisted snapshots, oldest to
// newest. A scope below the minimum returns an honest "not enough history yet".
export async function layer2Trend(orgId: string, scope: Scope, limit = 30): Promise<Layer2Trend> {
  const { entityType, entityId } = entityFor(orgId, scope);
  const rows = await prisma.event.findMany({
    where: { orgId, source: "layer2-posture", type: LAYER2_POSTURE_EVENT, entityType, entityId },
    orderBy: { createdAt: "desc" },
    take: limit,
    select: { createdAt: true, payload: true },
  });
  const num = (v: unknown) => (typeof v === "number" ? v : 0);
  const points: Layer2TrendPoint[] = rows
    .reverse()
    .map((r) => {
      const p = (r.payload ?? {}) as Record<string, unknown>;
      return {
        at: r.createdAt,
        found: num(p.found),
        clean: num(p.clean),
        unavailable: num(p.unavailable),
        roadmap: num(p.roadmap),
        covered: num(p.covered),
        openFindings: num(p.openFindings),
      };
    });
  return {
    points,
    enough: points.length >= MIN_L2_TREND_POINTS,
    latest: points.length ? points[points.length - 1] : null,
    previous: points.length >= 2 ? points[points.length - 2] : null,
  };
}
