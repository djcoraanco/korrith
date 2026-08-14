/*
 * Layer 1 capability test (runs under tsx, no browser, no live network needed):
 *   - cert-watch: the CDN edge detector classifies Cloudflare and Fastly ranges
 *     and leaves a plain origin IP alone (proxy awareness foundation);
 *   - re-scan verification: a passing re-scan flips the matching open finding to
 *     resolved with the verifying scan as evidence, and ungates it from Layer 3;
 *   - proxy-aware host linkage: the deterministic analysis raises no "no assigned
 *     host" finding for a CDN-fronted domain, but does for a plain origin domain.
 * Uses throwaway records and cleans them up. ANTHROPIC_API_KEY must be unset so
 * the deterministic analysis path runs.
 */
import { PrismaClient } from "@prisma/client";

import { cdnProvider } from "@/lib/agents/cdn-ranges";
import { verifyRescanResolved } from "@/lib/agents/site-posture";
import { analyzeEntity } from "@/lib/argus";

const prisma = new PrismaClient();
const orgId = "seed-operator-org";
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

async function main() {
  // 1) CDN edge detector.
  check(cdnProvider("104.16.10.10") === "Cloudflare", "Cloudflare 104.16/13 not detected");
  check(cdnProvider("172.67.1.1") === "Cloudflare", "Cloudflare 172.64/13 not detected");
  check(cdnProvider("151.101.1.1") === "Fastly", "Fastly 151.101/16 not detected");
  check(cdnProvider("203.0.113.10") === null, "plain origin IP wrongly flagged as CDN");
  check(cdnProvider(null) === null, "null IP not handled");

  // A throwaway client + sites to drive the engine.
  const client = await prisma.client.create({ data: { orgId, name: `L1Test ${Date.now()}`, status: "active" } });
  const mkSite = async (domain: string, ip: string | null) => {
    const s = await prisma.site.create({ data: { orgId, clientId: client.id, name: domain, url: `https://${domain}`, status: "active" } });
    await prisma.domain.create({ data: { orgId, siteId: s.id, name: domain } });
    const ev = await prisma.event.create({
      data: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: s.id, payload: { host: domain, ip, headers: { grade: "F", missing: ["HSTS"], present: [], score: 0, total: 6 }, tls: { protocol: "TLSv1.3", authorized: true, grade: "A", cert: { validTo: "2030-01-01T00:00:00.000Z", validFrom: "2026-01-01T00:00:00.000Z", daysRemaining: 1300, issuer: "Let's Encrypt" } } } },
    });
    return { s, ev };
  };

  // 2) Re-scan verification flips an open finding to resolved.
  const { s: rsSite, ev } = await mkSite("rescan.example", "203.0.113.50");
  const finding = await prisma.insight.create({ data: { orgId, title: "rescan.example security headers: grade F (0 of 6)", recommendation: "Add headers.", severity: "medium", sourceAgent: "site-posture", entityType: "site", entityId: rsSite.id, status: "open" } });
  const before = (await prisma.insight.findUnique({ where: { id: finding.id } }))!.status;
  const resolvedCount = await verifyRescanResolved(orgId, rsSite.id, ev.id, [{ marker: "security header", passing: true }]);
  const after = await prisma.insight.findUnique({ where: { id: finding.id } });
  check(before === "open", `precondition: finding should start open (was ${before})`);
  check(resolvedCount === 1 && after?.status === "resolved", `re-scan did not resolve a passing finding (count ${resolvedCount}, status ${after?.status})`);
  check(after?.eventId === ev.id, "resolved finding does not carry the verifying scan as evidence");

  // 3) Proxy-aware host linkage: a CDN-fronted site raises no "no assigned host".
  const proxied = await mkSite("proxied.example", "104.16.20.20"); // Cloudflare edge
  const plain = await mkSite("origin.example", "198.51.100.5"); // plain origin
  if (process.env.ANTHROPIC_API_KEY) problems.push("ANTHROPIC_API_KEY set: deterministic path will not run; unset it for this test");
  await analyzeEntity(orgId, "site", proxied.s.id);
  await analyzeEntity(orgId, "site", plain.s.id);
  const proxiedHostFinding = await prisma.insight.findFirst({ where: { orgId, entityType: "site", entityId: proxied.s.id, title: { contains: "no assigned host" } } });
  const plainHostFinding = await prisma.insight.findFirst({ where: { orgId, entityType: "site", entityId: plain.s.id, title: { contains: "no assigned host" } } });
  check(!proxiedHostFinding, "false 'no assigned host' finding raised for a CDN-fronted domain");
  check(Boolean(plainHostFinding), "expected 'no assigned host' finding for a plain origin domain was not raised");

  // Cleanup.
  for (const s of [rsSite, proxied.s, plain.s]) {
    await prisma.initiative.deleteMany({ where: { insight: { entityType: "site", entityId: s.id } } });
    await prisma.insight.deleteMany({ where: { entityType: "site", entityId: s.id } });
    await prisma.event.deleteMany({ where: { entityType: "site", entityId: s.id } });
    await prisma.site.delete({ where: { id: s.id } });
  }
  await prisma.insight.deleteMany({ where: { orgId, entityType: "client", entityId: client.id } });
  await prisma.client.delete({ where: { id: client.id } });

  if (problems.length) {
    console.error(`LAYER 1 CAPABILITY FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Layer 1 capability OK: cert/CDN detector, re-scan resolves findings, proxy-aware host linkage.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
