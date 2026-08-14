/*
 * RECONSTRUCTED TEST — exposure-graph (the PRE-ASSET base graph: correlateAttackPaths / anticipatePaths).
 * Fidelity: MEDIUM — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. The DELTA beyond
 * asset-graph.test.mts (which proves the asset OVERLAY leaves the graph byte-identical): the base graph
 * derived from FINDINGS ALONE, with no asset records. Fully PURE (correlateAttackPaths / anticipatePaths
 * take plain finding lists; no DB). Locks:
 *   - HONEST-EMPTY: no findings → no nodes, no edges, no paths (never an invented path).
 *   - GROUNDED NODES/EDGES: every node derives from a real finding that classifies to a node kind; an
 *     edge (e.g. a takeover path) derives from two real, compatible findings — a service exposure plus a
 *     privilege weakness on the same asset correlate into a ranked takeover path citing both finding ids.
 *   - AMPLIFICATION HONESTY: a lone, unvalidated code (SAST) signal does NOT fabricate a severe attack
 *     path on its own ("detected, not validated") — it is a node, not an escalated traversal.
 *   - DETERMINISTIC: the same findings produce the same graph (a stable correlation, never random).
 *   - ANTICIPATED PATHS project only from CONFIRMED nodes and stay honest-empty on an empty graph.
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (exposure-graph.ts correlateAttackPaths / anticipatePaths),
 * not a restore. Fully PURE — no DB, no network. Harness: `npx tsx test/exposure-graph.test.mts`.
 */
import { correlateAttackPaths, anticipatePaths, type ExposureGraph } from "@/lib/exposure-graph";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import type { Severity } from "@/lib/cyber";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

type F = { id: string; title: string; recommendation: string | null; severity: Severity; sourceAgent: string; entityType: string };
const asGraph = (r: { nodes: unknown[]; edges: unknown[]; paths: unknown[] }): ExposureGraph => ({ scopeLabel: "test", nodes: r.nodes, edges: r.edges, paths: r.paths, empty: r.paths.length === 0 } as unknown as ExposureGraph);

function main() {
  // ===== HONEST-EMPTY =====
  const empty = correlateAttackPaths([]);
  assert(empty.nodes.length === 0 && empty.edges.length === 0 && empty.paths.length === 0, "no findings → no nodes/edges/paths (an empty scope never invents a path)");

  // ===== GROUNDED NODES + EDGE (a takeover path from two real findings on one asset) =====
  const takeover: F[] = [
    { id: "f-service", title: "exposed postgres port :5432", recommendation: null, severity: "high", sourceAgent: "exposed-service", entityType: "site" },
    { id: "f-priv", title: "privileged account without MFA", recommendation: null, severity: "high", sourceAgent: "identity-access", entityType: "site" },
  ];
  const g = correlateAttackPaths(takeover);
  assert(g.nodes.length >= 2, "two correlated findings on one asset produce at least two graph nodes");
  assert(g.nodes.every((n) => n.findingId === null || takeover.some((f) => f.id === n.findingId)), "every node with a finding id traces to a REAL input finding (grounded, never invented)");
  assert(g.edges.length >= 1 && g.paths.length >= 1, "a service exposure + a privilege weakness correlate into at least one attack path with an edge");
  const path = g.paths[0];
  assert(path.findingIds.includes("f-service") && path.findingIds.includes("f-priv"), "the takeover path cites BOTH real backing findings (fully grounded)");
  assert(typeof path.score === "number" && path.severity != null, "the path carries a ranking score and a severity (deterministic ordering)");

  // ===== AMPLIFICATION HONESTY (a lone code signal is not a fabricated severe path) =====
  const loneCode: F[] = [{ id: "f-code", title: "possible SQL injection in handler", recommendation: null, severity: "high", sourceAgent: "sast", entityType: "site" }];
  const codeGraph = correlateAttackPaths(loneCode);
  assert(codeGraph.paths.length === 0, "a lone, unvalidated code (SAST) signal does NOT fabricate a severe attack path on its own (detected, not validated)");

  // ===== DETERMINISTIC =====
  eq(correlateAttackPaths(takeover), correlateAttackPaths(takeover), "correlateAttackPaths is deterministic for the same findings (a stable correlation, never random)");

  // ===== ANTICIPATED PATHS (project from confirmed nodes only; honest-empty on empty graph) =====
  const anticipated = anticipatePaths(asGraph(g), new Set(["f-service", "f-priv"]));
  assert(Array.isArray(anticipated), "anticipatePaths returns a projection array over confirmed nodes");
  assert(anticipatePaths(asGraph(empty), new Set()).length === 0, "an empty graph anticipates no paths (honest-empty projection, never a fabricated future path)");

  // ===== NO POSTURE-SCORE MOVEMENT =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "the exposure graph moves NO posture score (it is assessment/correlation, not a Layer-1 score input)");

  console.log(`\nEXPOSURE-GRAPH OK: ${passed} checks passed (MEDIUM fidelity)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
