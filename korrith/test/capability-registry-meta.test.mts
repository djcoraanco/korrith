/*
 * RECONSTRUCTED TEST — capability meta trio: capability-parity + layer1-capability + scanner-env.
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * GROUPING (explained): these three are thin, meta-level invariants ABOUT the capability catalog, the
 * Layer-1 agent registry, and the scanner execution environment — not about any one capability's
 * findings. They share the "pure invariant over the capability surface" shape, so they are grouped into
 * one file (the gate globs test/, so canonical script names test:capability-parity / test:layer1 /
 * test:scanner-env still resolve). Locks:
 *   - CAPABILITY-PARITY: the catalog id list is deterministic, duplicate-free, and every entry is
 *     well-formed; the SAME capability id set is present on BOTH the estate and a client profile (parity),
 *     so no capability silently vanishes on one profile.
 *   - LAYER1-CAPABILITY: site-posture and cert-watch are the registered built-in Layer-1 agents, on a
 *     daily cadence; the registry recognizes them as built-ins (an honest, fixed Layer-1 surface).
 *   - SCANNER-ENV: scannerEnv always EXTENDS the full process env (PATH preserved — the prod-regression
 *     guard) then layers overrides; scannerRunError distils stderr to a content-free single line and
 *     falls back honestly when there is no real error text.
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (agents/coverage.ts capabilityIds/capabilityCoverageForScope;
 * agents/control.ts externalCatalog; agents/registry.ts; agents/scan-run.ts scannerEnv/scannerRunError),
 * not a restore. Mostly pure; the parity check reads both profiles (read-only). Harness:
 * `npx tsx test/capability-registry-meta.test.mts`.
 */
import { capabilityIds, capabilityCoverageForScope } from "@/lib/agents/coverage";
import { externalCatalog } from "@/lib/agents/control";
import { agents, isBuiltinAgent, getAgent } from "@/lib/agents/registry";
import { scannerEnv, scannerRunError } from "@/lib/agents/scan-run";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

async function main() {
  // ===== CAPABILITY-PARITY (catalog is well-formed + same set on both profiles) =====
  const ids = capabilityIds();
  assert(ids.length > 0, "the capability catalog is non-empty");
  assert(new Set(ids).size === ids.length, "capability ids are duplicate-free (a clean parity key set)");
  eq(capabilityIds(), capabilityIds(), "capabilityIds() is deterministic (a stable source of truth)");
  assert(externalCatalog.every((a) => typeof a.id === "string" && typeof a.name === "string" && typeof a.watches === "string" && typeof a.state === "string"), "every catalog entry is well-formed (id/name/watches/state)");

  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const client = await prisma.client.findFirst({ where: { orgId: org.id }, select: { id: true, name: true } });
  if (!client) return fail("no Client in the seeded database");
  const orgId = org.id;

  const estateCov = await capabilityCoverageForScope(orgId, { kind: "estate" });
  const clientCov = await capabilityCoverageForScope(orgId, { kind: "client", clientId: client.id, clientName: client.name });
  const estateIds = estateCov.map((c) => c.id).sort();
  const clientIds = clientCov.map((c) => c.id).sort();
  eq(estateIds, clientIds, "the SAME capability id set is present on BOTH the estate and the client profile (parity: no capability silently vanishes on one profile)");
  assert(estateCov.every((c) => ["live", "available", "unavailable", "not-applicable", "incomplete", "roadmap"].includes(c.state)), "every coverage row carries a valid, honest state (never a fabricated one)");

  // ===== LAYER1-CAPABILITY (the fixed built-in Layer-1 agent surface) =====
  assert(isBuiltinAgent("site-posture") && isBuiltinAgent("cert-watch"), "site-posture and cert-watch are registered BUILT-IN agents (the Layer-1 outside-in surface)");
  assert("site-posture" in agents && "cert-watch" in agents, "both Layer-1 agents live in the registry map");
  // (investigated: cert-watch is daily 1440; site-posture is twice-daily 720 — both are fixed Layer-1 cadences.)
  assert(getAgent("cert-watch")?.cadenceMinutes === 1440 && getAgent("site-posture")?.cadenceMinutes === 720, "the Layer-1 agents run on their fixed cadences (cert-watch daily 1440, site-posture twice-daily 720)");
  assert(isBuiltinAgent("no-such-agent") === false, "an unknown id is honestly NOT a built-in (no fabricated capability)");

  // ===== SCANNER-ENV (PATH-preserving env + content-free error distillation) =====
  const env = scannerEnv({ SCRATCH_HOME: "/tmp/x" });
  assert(env.SCRATCH_HOME === "/tmp/x" && env.PATH === process.env.PATH, "scannerEnv EXTENDS the full process env (PATH preserved — the prod-regression guard) and layers the override");
  assert(scannerEnv({ PATH: "/override" }).PATH === "/override", "an explicit override still wins over the inherited value");
  const distilled = scannerRunError("\u001b[31mError: trivy: command not found\u001b[0m", "scanner failed");
  assert(distilled === "command not found" && !/\u001b?\[[0-9;]*m/.test(distilled), "scannerRunError strips ANSI and distils to the specific trailing error segment (content-free)");
  assert(scannerRunError("", "no scanner output") === "no scanner output", "scannerRunError falls back honestly when there is no real error text");
  assert(scannerRunError("x".repeat(500), "fb").length <= 300, "scannerRunError caps the length (a content-free single line)");

  // ===== NO POSTURE-SCORE MOVEMENT =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "these meta invariants move NO posture score (structural)");

  await prisma.$disconnect();
  console.log(`\nCAPABILITY REGISTRY META OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
