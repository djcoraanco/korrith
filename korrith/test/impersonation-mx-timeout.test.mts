/*
 * The stuck-sweep fix: brand-impersonation's per-candidate MX lookup is bounded, so a hung/black-holing
 * resolver can never park the capability (which otherwise ate the 180 s scope timeout every sweep). Honesty
 * lock: a timed-out MX reads honest-UNKNOWN, NEVER a fabricated "clear" (a real absence). Red-test rule
 * absolute -- a red here means fix the code, never weaken the assertion.
 *
 * Harness: `npx tsx test/impersonation-mx-timeout.test.mts`.
 */
import { generateLookalikes, scanBrandImpersonation, type ImpersonationProvider } from "@/lib/agents/brand-impersonation-scan";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const MARK = "MXTIMEOUT";
const BRAND = `${MARK.toLowerCase()}brand.example`;
const NOW = new Date("2026-02-01T00:00:00.000Z");
const provFor = (target: string): ImpersonationProvider => ({ id: "stub", check: async () => [{ candidate: target, signals: ["dns"] }] });
const mailOf = (evidence: unknown): string | undefined => (evidence as { lifecycle?: { mailStatus?: string } } | null)?.lifecycle?.mailStatus;

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: `${MARK}-client`, status: "active" }, select: { id: true } });

  try {
    const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: `${MARK}-site`, crownJewel: false }, select: { id: true } });
    await prisma.domain.create({ data: { orgId, siteId: site.id, name: BRAND, isRoot: true, verificationStatus: "verified", verificationEvidence: { method: "test" } } });

    const cands = generateLookalikes(BRAND).map((c) => c.candidate);
    if (cands.length < 2) return fail("expected the brand to generate at least two lookalike candidates");
    const hangCand = cands[0];
    const absCand = cands[1];

    // 1) A hung/never-resolving MX lookup no longer parks the capability: it loses the race at the per-lookup
    //    bound (50 ms here) and the scan completes -- NOT the 180 s scope timeout.
    const t0 = Date.now();
    await scanBrandImpersonation(orgId, client.id, {
      provider: provFor(hangCand),
      resolveMx: () => new Promise<string[] | null>(() => {}), // never resolves (a black-hole resolver)
      mxTimeoutMs: 50,
      now: NOW,
    });
    const elapsed = Date.now() - t0;
    assert(elapsed < 5_000, `a hung MX lookup no longer parks the capability: the scan completed in ${elapsed} ms (per-lookup bound 50 ms), not the 180 s scope timeout`);

    // 2) A timed-out MX reads honest-UNKNOWN (never a fabricated absence).
    const hangRow = await prisma.impersonationDomain.findFirst({ where: { orgId, clientId: client.id, candidate: hangCand.toLowerCase() }, select: { evidence: true } });
    assert(mailOf(hangRow?.evidence) === "unknown", `a timed-out MX lookup reads honest-unknown (got "${mailOf(hangRow?.evidence)}"), NEVER a fabricated clear`);

    // 3) A REAL MX absence reads "clear" -- and is DISTINCT from a timeout, so the fix never collapses
    //    unknown into a fabricated clear.
    await scanBrandImpersonation(orgId, client.id, { provider: provFor(absCand), resolveMx: async () => [], mxTimeoutMs: 50, now: NOW });
    const absRow = await prisma.impersonationDomain.findFirst({ where: { orgId, clientId: client.id, candidate: absCand.toLowerCase() }, select: { evidence: true } });
    assert(mailOf(absRow?.evidence) === "clear", `a REAL MX absence reads clear (got "${mailOf(absRow?.evidence)}")`);
    assert(mailOf(hangRow?.evidence) !== mailOf(absRow?.evidence), "timeout (unknown) and real-absence (clear) are DISTINCT: the per-lookup timeout never collapses unknown into a fabricated clear");

    // 4) A genuinely confirmed MX still reads confirmed (the bound never suppresses a real, fast answer).
    const confCand = cands.length > 2 ? cands[2] : `mail-${hangCand}`;
    await scanBrandImpersonation(orgId, client.id, { provider: provFor(confCand), resolveMx: async () => ["mail.host"], mxTimeoutMs: 50, now: NOW });
    const confRow = await prisma.impersonationDomain.findFirst({ where: { orgId, clientId: client.id, candidate: confCand.toLowerCase() }, select: { evidence: true } });
    assert(mailOf(confRow?.evidence) === "confirmed", `a real, fast MX answer still reads confirmed (got "${mailOf(confRow?.evidence)}") -- the bound never suppresses a genuine signal`);

    // 5) PART 3 -- the abort signal reaches the enrichment: an already-aborted signal short-circuits the
    //    lookup (cooperative cancellation), so NO lookup is started (nothing leaks) and the candidate reads
    //    honest-unknown, never a fabricated result.
    let resolveCalls = 0;
    const ac = new AbortController();
    ac.abort();
    const abortCand = cands.length > 3 ? cands[3] : `z-${absCand}`;
    await scanBrandImpersonation(orgId, client.id, { provider: provFor(abortCand), resolveMx: async () => { resolveCalls++; return ["mail.host"]; }, signal: ac.signal, now: NOW });
    assert(resolveCalls === 0, "an aborted signal REACHES the enrichment: the MX lookup is not started (cooperative cancellation), so a timed-out capability stops leaking");
    const abRow = await prisma.impersonationDomain.findFirst({ where: { orgId, clientId: client.id, candidate: abortCand.toLowerCase() }, select: { evidence: true } });
    assert(mailOf(abRow?.evidence) === "unknown", `an aborted candidate reads honest-unknown (got "${mailOf(abRow?.evidence)}"), never a fabricated result`);
  } finally {
    await prisma.impersonationDomain.deleteMany({ where: { orgId, clientId: client.id } });
    const ins = await prisma.insight.findMany({ where: { orgId, entityType: "client", entityId: client.id }, select: { id: true } });
    await prisma.insight.deleteMany({ where: { id: { in: ins.map((i) => i.id) } } });
    await prisma.domain.deleteMany({ where: { name: BRAND } });
    await prisma.site.deleteMany({ where: { orgId, name: { startsWith: MARK } } });
    await prisma.client.deleteMany({ where: { orgId, name: { startsWith: MARK } } });
  }

  await prisma.$disconnect();
  console.log(`\nIMPERSONATION MX TIMEOUT OK: ${passed} checks passed`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
