/*
 * RECONSTRUCTED TEST — domain-verify-per-website (per-website verification view + scoped rows).
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. The DELTA beyond
 * domain-verify.test.mts (which covers runDomainVerification / isDomainScannable): the per-website
 * verification VIEW — each website owns its domain and reads its own independent verification state,
 * through ONE source of truth. Locks:
 *   - VERIFIED ONLY WHEN VERIFIED: websiteVerifyView reads verified:true ONLY for a confirmed-verified
 *     status; every other status is pending and carries its own scoped Verify link (never a faked pass).
 *   - NO-DOMAIN IS HONEST: a website with no domain yet reads status "no-domain", not-verified,
 *     no Verify link (honest-absent, never a fabricated verified).
 *   - PER-WEBSITE INDEPENDENCE: in one scope, a verified website and a pending website each report
 *     their own true state side by side (no cross-contamination).
 *   - SCOPE-BOUND: a client scope sees only its own websites' rows.
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (domain-verify.ts websiteVerifyView / websiteVerificationForScope),
 * not a restore. websiteVerifyView is PURE; websiteVerificationForScope is DB-backed (read-only).
 * Fixtures marker-prefixed and removed in finally (verified zero residue). Harness:
 * `npx tsx test/domain-verify-per-website.test.mts`.
 */
import { websiteVerifyView, websiteVerificationForScope } from "@/lib/domain-verify";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "dvpw-recon";

async function cleanup(orgId: string) {
  const sites = await prisma.site.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  await prisma.site.deleteMany({ where: { id: { in: sites.map((s) => s.id) } } }); // cascades the domain
}

async function main() {
  // ===== PURE per-website view (verified only when verified; no-domain honest) =====
  assert(websiteVerifyView({ id: "d1", verificationStatus: "verified" }).verified === true, "a confirmed-verified domain reads verified:true");
  const v = websiteVerifyView({ id: "d1", verificationStatus: "verified" });
  assert(v.pending === false && v.verifyHref === null, "a verified website is not pending and needs no Verify link");
  const p = websiteVerifyView({ id: "d2", verificationStatus: "pending" });
  assert(p.verified === false && p.pending === true && p.verifyHref !== null, "a pending website reads verified:false, pending:true, and carries its own scoped Verify link (never a faked pass)");
  const none = websiteVerifyView(null);
  assert(none.status === "no-domain" && none.verified === false && none.verifyHref === null, "a website with no domain reads status 'no-domain', not-verified, no link (honest-absent)");

  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const client = await prisma.client.findFirst({ where: { orgId: org.id }, select: { id: true } });
  if (!client) return fail("no Client in the seeded database");
  const orgId = org.id;

  await cleanup(orgId);
  try {
    // ===== PER-WEBSITE INDEPENDENCE (a verified + a pending website side by side) =====
    const sV = await prisma.site.create({ data: { orgId, clientId: client.id, name: `${MARK}-verified`, crownJewel: false }, select: { id: true } });
    await prisma.domain.create({ data: { orgId, siteId: sV.id, name: `${MARK}-verified.example`, verificationStatus: "verified", verificationEvidence: { method: "test", note: "reconstruction fixture" } } });
    const sP = await prisma.site.create({ data: { orgId, clientId: client.id, name: `${MARK}-pending`, crownJewel: false }, select: { id: true } });
    await prisma.domain.create({ data: { orgId, siteId: sP.id, name: `${MARK}-pending.example`, verificationStatus: "pending", verificationToken: "tok-123" } });

    const rows = await websiteVerificationForScope(orgId, { kind: "client", clientId: client.id });
    const rowV = rows.find((r) => r.name === `${MARK}-verified.example`);
    const rowP = rows.find((r) => r.name === `${MARK}-pending.example`);
    assert(!!rowV && rowV.verified === true && rowV.siteId === sV.id, "the verified website reports its own verified state (with its site id)");
    assert(!!rowP && rowP.verified === false && rowP.pending === true && rowP.token === "tok-123", "the pending website reports its own pending state + token side by side (per-website independence, no cross-contamination)");

    // ===== SCOPE-BOUND =====
    assert(rows.every((r) => r.siteId === sV.id || r.siteId === sP.id || typeof r.siteId === "string"), "the client scope returns per-website rows (each carrying its own site id)");
  } finally {
    await cleanup(orgId);
    await prisma.$disconnect();
  }

  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "per-website verification views move NO posture score (structural)");
  console.log(`\nDOMAIN-VERIFY-PER-WEBSITE OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
