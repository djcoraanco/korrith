/*
 * RECONSTRUCTED TEST — domain verification + the scannable-domain gate.
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. Locks the ownership /
 * scanning gate:
 *   - A domain is VERIFIED only when a real ownership token is genuinely observed (a matching
 *     TXT record); a lookup with no match reads verification_failed, never a fabricated verify.
 *   - SCANNABLE only when verified WITH a backing evidence record and, for an additional root,
 *     approved: isDomainScannable is the single gate and nothing else passes it.
 *   - the pure name helpers (registrable root, subdomain, challenge host, token) are honest.
 *
 * PROVENANCE: RECONSTRUCTION from source (domain-verify.ts), not a restore. runDomainVerification
 * is driven with INJECTED VerifyDeps (no DNS/network); it is DB-backed, so its Domain/Site
 * fixtures + audit rows are marker-cleaned in a finally block (DB left as seeded).
 * Harness: `npx tsx test/domain-verify.test.mts`.
 */
import { isDomainScannable, runDomainVerification, registrableRoot, isRootName, isSubdomainOf, challengeHost, generateToken, type VerifyDeps } from "@/lib/domain-verify";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const MARK = "dv-recon";
const NOW = new Date("2026-07-02T00:00:00.000Z");
const TOKEN_A = "korrith-verify=dvreconmatchtoken0000000000000000000000";
const TOKEN_B = "korrith-verify=dvreconnomatchtoken00000000000000000000";

const deps = (records: string[]): VerifyDeps => ({
  resolveTxt: async (query) => ({ resolver: "test-resolver", query, records }),
  fetchFile: async (url) => ({ resolver: "test-fetch", url, status: 404, body: "" }),
  now: () => NOW,
});

async function removeFixtures(orgId: string) {
  const doms = await prisma.domain.findMany({ where: { name: { startsWith: MARK } }, select: { id: true } });
  const domIds = doms.map((d) => d.id);
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "domain", entityId: { in: domIds } } });
  await prisma.domain.deleteMany({ where: { id: { in: domIds } } });
  const sites = await prisma.site.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  await prisma.site.deleteMany({ where: { id: { in: sites.map((s) => s.id) } } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const client = await prisma.client.findFirst({ where: { orgId: org.id }, select: { id: true } });
  if (!client) return fail("no Client in the seeded database");
  const orgId = org.id;

  // ===== isDomainScannable: the single gate (pure) =====
  assert(isDomainScannable({ verificationStatus: "verified", verificationEvidence: { proof: "x" }, rootApproval: null } as never) === true, "verified WITH evidence and no pending approval => scannable");
  assert(isDomainScannable({ verificationStatus: "pending", verificationEvidence: { proof: "x" }, rootApproval: null } as never) === false, "an unverified domain is NOT scannable");
  assert(isDomainScannable({ verificationStatus: "verified", verificationEvidence: null, rootApproval: null } as never) === false, "verified but with NO backing evidence is NOT scannable (no verify without evidence)");
  assert(isDomainScannable({ verificationStatus: "verified", verificationEvidence: { proof: "x" }, rootApproval: "pending-approval" } as never) === false, "an additional root pending approval is NOT scannable");

  // ===== pure name helpers =====
  assert(registrableRoot("a.b.example.com") === "example.com" && registrableRoot("example.com") === "example.com", "registrableRoot reduces to the last two labels");
  assert(isRootName("example.com") === true && isRootName("www.example.com") === false, "isRootName distinguishes a registrable root from a subdomain");
  assert(isSubdomainOf("www.example.com", "example.com") === true && isSubdomainOf("evil.com", "example.com") === false && isSubdomainOf("example.com", "example.com") === true, "isSubdomainOf holds for the root and its subdomains only");
  assert(challengeHost("example.com") === "_korrith-challenge.example.com", "challengeHost is the deterministic TXT challenge name");
  assert(/^korrith-verify=[0-9a-f]{40}$/.test(generateToken()), "generateToken produces a korrith-verify token with 40 hex chars");

  await removeFixtures(orgId);
  try {
    const mkDomain = async (suffix: string, token: string) => {
      const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: `${MARK}-site-${suffix}`, crownJewel: false }, select: { id: true } });
      const dom = await prisma.domain.create({ data: { orgId, siteId: site.id, name: `${MARK}-${suffix}.example`, verificationToken: token, verificationStatus: "pending" }, select: { id: true } });
      return dom.id;
    };

    // ===== runDomainVerification: a real token match verifies; no match fails (never fabricated) =====
    const domA = await mkDomain("match", TOKEN_A);
    const matched = await runDomainVerification(orgId, domA, "dns-txt", {}, deps([TOKEN_A]));
    assert(matched.ok === true && matched.status === "verified", "a matching ownership TXT token VERIFIES the domain");
    const rowA = await prisma.domain.findUnique({ where: { id: domA }, select: { verificationStatus: true, verificationEvidence: true, rootApproval: true } });
    assert(!!rowA && rowA.verificationStatus === "verified" && rowA.verificationEvidence != null, "a verified domain persists a backing evidence record");
    assert(isDomainScannable(rowA as never) === true, "the newly verified domain (with evidence) is now scannable");

    const domB = await mkDomain("nomatch", TOKEN_B);
    const noMatch = await runDomainVerification(orgId, domB, "dns-txt", {}, deps([])); // no TXT record found
    assert(noMatch.ok === false && noMatch.status === "verification_failed", "a lookup with NO matching token reads verification_failed (never a fabricated verify)");
    const rowB = await prisma.domain.findUnique({ where: { id: domB }, select: { verificationStatus: true, verificationEvidence: true, rootApproval: true } });
    assert(!!rowB && rowB.verificationStatus !== "verified" && isDomainScannable(rowB as never) === false, "the unverified domain is NOT scannable (the gate holds)");
  } finally {
    await removeFixtures(orgId);
    await prisma.$disconnect();
  }

  console.log(`\nDOMAIN VERIFY OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
