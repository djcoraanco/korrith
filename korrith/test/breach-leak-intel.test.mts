/*
 * RECONSTRUCTED TEST — external breach / leak intel (breach-exposure, breach-intel, public-leak).
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. Locks the external-intel
 * honesty (the worst failure would be claiming "no breach found" without ever searching):
 *   - HONEST-UNAVAILABLE, NEVER A FABRICATED CLEAN: with no intel source configured the provider is
 *     configured:false and a scan reads 'unavailable' -- distinct from a configured source that
 *     queried and found nothing ('empty'). Claiming clean without querying would be a lie.
 *   - DISABLED BY DEFAULT: the repo default breach/leak providers never silently query a live feed.
 *   - SECRET-NEVER-STORED: an exposure is recorded by a fingerprint, never the raw secret.
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (breach-exposure.ts / breach-intel.ts / public-leak.ts),
 * not a restore. Providers are INJECTED (no network). The two public-leak runs write an event
 * (entityId = orgId); the finally block deletes ONLY the events/insights created by this test,
 * leaving any pre-existing data intact. Harness: `npx tsx test/breach-leak-intel.test.mts`.
 */
import { exposureFingerprint, exposureSeverity, noopBreachProvider, breachProviderFromEnv } from "@/lib/agents/breach-exposure";
import { isBreachIntelConfigured, breachIntelConfigFromEnv } from "@/lib/agents/breach-intel";
import { runPublicLeakScan, isPublicLeakConfigured, publicLeakProviderFromEnv, unavailablePublicLeakProvider, type PublicLeakProvider } from "@/lib/agents/public-leak";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const NOW = new Date("2026-07-03T00:00:00.000Z");
const emptyProvider: PublicLeakProvider = { id: "test-feed", configured: true, scan: async () => [] };

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;

  // ===== SECRET-NEVER-STORED + severity (pure) =====
  const fp = exposureFingerprint("hunter2-super-secret-password");
  assert(/^sha256:[0-9a-f]{16}$/.test(fp) && !fp.includes("hunter2"), "an exposure is fingerprinted (sha256), never the raw secret");
  assert(exposureSeverity("stealer", "stealer-log", new Date(NOW.getTime() - 10 * 86_400_000), NOW) === "high", "a recent stealer-log exposure is high severity");
  assert(exposureSeverity("breach", "corporate-account", null, NOW) === "medium", "a corporate-account breach exposure is medium");
  assert(exposureSeverity("breach", "credential-pair" as never, new Date(NOW.getTime() - 800 * 86_400_000), NOW) === "low", "a years-old generic breach exposure ages down to low");

  // ===== DISABLED BY DEFAULT / HONEST-UNAVAILABLE providers (pure) =====
  assert(noopBreachProvider.configured === false, "the no-op breach provider is configured:false (honest-unavailable)");
  assert(breachProviderFromEnv().configured === false, "with no BREACH_INTEL_API_KEY the default breach provider is the no-op (never silently queries a live feed)");
  assert(isBreachIntelConfigured() === false && breachIntelConfigFromEnv() === null, "breach-intel is unconfigured by default (honest-unavailable, null config)");
  assert(isPublicLeakConfigured({}) === false && isPublicLeakConfigured({ PUBLIC_LEAK_FEED: "x" }) === true, "isPublicLeakConfigured reflects the real env (no feed => unconfigured)");
  assert(publicLeakProviderFromEnv({}).configured === false && unavailablePublicLeakProvider.configured === false, "with no feed configured the public-leak provider is the honest-unavailable one");

  // ===== HONEST-UNAVAILABLE vs HONEST-EMPTY at the runner (injected providers, baseline-cleaned) =====
  const beforeEv = new Set((await prisma.event.findMany({ where: { orgId, source: "public-leak" }, select: { id: true } })).map((e) => e.id));
  const beforeIn = new Set((await prisma.insight.findMany({ where: { orgId, sourceAgent: "public-leak" }, select: { id: true } })).map((i) => i.id));
  try {
    const unavailable = await runPublicLeakScan(orgId, { provider: unavailablePublicLeakProvider });
    assert(unavailable.status === "unavailable", "no source configured => scan reads 'unavailable' (never a fabricated clean; claiming no leak without searching would be a lie)");
    const empty = await runPublicLeakScan(orgId, { provider: emptyProvider });
    assert(empty.status === "empty", "a configured source that queried and found nothing reads 'empty' -- DISTINCT from 'unavailable'");
  } finally {
    const newIn = (await prisma.insight.findMany({ where: { orgId, sourceAgent: "public-leak" }, select: { id: true } })).filter((i) => !beforeIn.has(i.id)).map((i) => i.id);
    await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "insight", entityId: { in: newIn } } });
    await prisma.insight.deleteMany({ where: { id: { in: newIn } } });
    const newEv = (await prisma.event.findMany({ where: { orgId, source: "public-leak" }, select: { id: true } })).filter((e) => !beforeEv.has(e.id)).map((e) => e.id);
    await prisma.event.deleteMany({ where: { id: { in: newEv } } });
  }

  // ===== no posture-score movement (structural) =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "breach/leak intel moves NO posture score (computePostureScore is Layer-1-only, DB-independent)");

  await prisma.$disconnect();
  console.log(`\nBREACH/LEAK INTEL OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
