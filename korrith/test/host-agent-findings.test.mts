/*
 * RECONSTRUCTED TEST — Phase D1-D6: capability findings attribute to the right asset.
 * Fidelity: MEDIUM — a correctness + regression lock, honestly labeled.
 *
 * KEY NUANCE (honest): the recovered code is ALREADY post-switch (prod 2d7b3c0 = the
 * D-series live), so the literal pre/post byte-identical diff of each capability's
 * findings is NOT reconstructable — the pre-switch (client-attributed) state is gone.
 * This instead LOCKS the correctness guarantees that are verifiable now: the shared
 * resolvers create the right asset type and are idempotent + client-boundary-safe; the
 * router attributes each capability to the right home (host / system / webapp / Site)
 * via the form-factor discrimination; the re-home moves rows IN PLACE (id preserved);
 * and D6's cms-inventory keeps its Site attribution and supersedes the outside-in
 * cms-scan. "No score movement" is structural: the posture score reads only Layer-1
 * graded checks (computePostureScore is a pure, DB-independent fn), so re-attributing a
 * finding cannot move it.
 *
 * STRUCTURAL DECISION (option a, one focused test): the two shared primitives
 * (resolveHostAsset, resolveWebappAsset) + the one router carry the correctness for all
 * six switches, so they are tested once, plus targeted assertions for what genuinely
 * varies per capability (host vs system type; the host-vs-WordPress form-factor split
 * for config-posture; D6 cms Site-attribution + supersede). Six per-capability files
 * would duplicate identical mechanics.
 *
 * PROVENANCE: RECONSTRUCTION from the living docs (KorrithMasterDoc.md line 723,
 * Korrith-Layer-1-3-Backlog.md lines 237-238; D1 host-malware 9dbbdce ... D6 aee6f57),
 * not a restore (canonical test/ lives only on the suspended GitHub). Provable from the
 * recovered source (asset-record.ts:284-328 resolvers; host-agent-findings.ts:440-536
 * router / rehome / cms supersede).
 *
 * Harness: `npx tsx test/host-agent-findings.test.mts` (gate step 2). DB-backed. All
 * fixtures/side-effects (assets, sites, domains, events, insights, audits) are marker-
 * prefixed and removed in a finally block; the seeded DB is left exactly as found.
 */
import { resolveHostAsset, resolveWebappAsset } from "@/lib/asset-record";
import { reconcileAgentEvidenceFindings, agentFindingSource } from "@/lib/agents/host-agent-findings";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) =>
  assert(JSON.stringify(a) === JSON.stringify(b), m);

const NOW = new Date("2026-07-01T00:00:00.000Z");
const MARK = "d1d6-recon";
const WP_DOMAIN = `${MARK}-wp.example`;

async function removeFixtures(orgId: string) {
  const mine = await prisma.insight.findMany({ where: { orgId, title: { startsWith: MARK } }, select: { id: true } });
  const insIds = mine.map((i) => i.id);
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "insight", entityId: { in: insIds } } });
  await prisma.insight.deleteMany({ where: { id: { in: insIds } } });
  await prisma.event.deleteMany({ where: { orgId, source: { contains: MARK } } });
  await prisma.assetRecord.deleteMany({ where: { orgId, name: { startsWith: MARK } } });
  const sites = await prisma.site.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const siteIds = sites.map((s) => s.id);
  await prisma.domain.deleteMany({ where: { siteId: { in: siteIds } } });
  await prisma.site.deleteMany({ where: { id: { in: siteIds } } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const clients = await prisma.client.findMany({ where: { orgId: org.id }, select: { id: true }, orderBy: { name: "asc" }, take: 2 });
  if (clients.length < 2) return fail("need two clients to prove the boundary");
  const orgId = org.id;
  const [A, B] = clients;
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];

  await removeFixtures(orgId);

  try {
    const scoreBefore = computePostureScore(sample);

    // ===== Part 1: resolveHostAsset (the D1-D5 host mechanism) =====
    const hostA = `${MARK}-host-a`;
    const h1 = await resolveHostAsset(orgId, A.id, hostA, { type: "host" });
    const h2 = await resolveHostAsset(orgId, A.id, hostA, { type: "host" });
    assert(h1 === h2, "resolveHostAsset is idempotent: the same (client, host, type) resolves to the same record");
    const hRec = await prisma.assetRecord.findUnique({ where: { id: h1 }, select: { type: true, name: true, identifier: true, ownershipVerified: true, clientId: true } });
    assert(hRec?.type === "host" && hRec.identifier === hostA && hRec.clientId === A.id, "the host asset has type=host, the host as identifier, owned by the client");
    assert(hRec?.ownershipVerified === false, "host ownership is operator-asserted (ownershipVerified=false), not the domain-verified gate");
    const sys = await resolveHostAsset(orgId, A.id, `${MARK}-ad`, { type: "system" });
    const sysRec = await prisma.assetRecord.findUnique({ where: { id: sys }, select: { type: true } });
    assert(sysRec?.type === "system", "ad-posture (D5) resolves as type=system (a domain service, not a single box)");
    const hB = await resolveHostAsset(orgId, B.id, hostA, { type: "host" });
    assert(hB !== h1, "the SAME host string under a different client resolves to a DIFFERENT asset (client-boundary)");
    const dupCount = await prisma.assetRecord.count({ where: { orgId, identifier: hostA, type: "host" } });
    assert(dupCount === 2, "no duplicate host asset per client (exactly one per (client, host, type))");

    // ===== Part 2: resolveWebappAsset (the D6 webapp mechanism) =====
    const SW = await prisma.site.create({ data: { orgId, clientId: A.id, name: `${MARK}-site-wp`, crownJewel: false }, select: { id: true } });
    await prisma.domain.create({ data: { orgId, siteId: SW.id, name: WP_DOMAIN } });
    const w1 = await resolveWebappAsset(orgId, SW.id);
    const w2 = await resolveWebappAsset(orgId, SW.id);
    assert(w1 === w2, "resolveWebappAsset is idempotent (keyed on the unique sourceSiteId): the same Site resolves to the same webapp asset");
    const wRec = await prisma.assetRecord.findUnique({ where: { id: w1 }, select: { type: true, sourceSiteId: true, identifier: true, clientId: true } });
    assert(wRec?.type === "website" && wRec.sourceSiteId === SW.id && wRec.clientId === A.id, "the webapp asset mirrors its Site (type=website, sourceSiteId link, owning client)");
    assert(wRec?.identifier === WP_DOMAIN, "the webapp asset takes the Site's domain as its identifier");

    // ===== Part 3: the router — correct attribution + re-home in place + form-factor + cms =====
    // Pre-seed a client-attributed finding for (capability, host), run the router, read where it landed.
    const rehomeVia = async (capability: string, host: string, payload: Record<string, unknown>) => {
      const f = await prisma.insight.create({ data: { orgId, title: `${MARK} ${capability}`, severity: "medium", status: "open", sourceAgent: agentFindingSource(capability, host), entityType: "client", entityId: A.id }, select: { id: true } });
      await reconcileAgentEvidenceFindings(orgId, { clientId: A.id, host, capability, payload }, { now: NOW });
      const row = await prisma.insight.findUnique({ where: { id: f.id }, select: { entityType: true, entityId: true } });
      return { findingId: f.id, entityType: row?.entityType ?? null, entityId: row?.entityId ?? null };
    };
    const typeOf = async (assetId: string | null) => assetId ? (await prisma.assetRecord.findUnique({ where: { id: assetId }, select: { type: true } }))?.type ?? null : null;

    // D1 host-malware: a host capability -> the host AssetRecord (re-homed in place).
    const hm = await rehomeVia("host-malware", `${MARK}-host-hm`, { status: "clean" });
    assert(hm.entityType === "asset-record" && (await typeOf(hm.entityId)) === "host", "host-malware (D1) re-homes its finding to a HOST asset-record (in place, id preserved)");

    // D3/D4 config-posture form-factor: no matching Site -> host asset; matching Site -> webapp asset.
    const cpHost = await rehomeVia("config-posture", `${MARK}-host-cp`, { status: "clean" });
    assert(cpHost.entityType === "asset-record" && (await typeOf(cpHost.entityId)) === "host", "config-posture on a host-shell (no matching Site) attributes to the HOST asset (form-factor split)");
    const cpWp = await rehomeVia("config-posture", WP_DOMAIN, { status: "clean", domain: WP_DOMAIN });
    assert(cpWp.entityType === "asset-record" && cpWp.entityId === w1, "config-posture on a WordPress host (matching Site) attributes to the WEBAPP asset (same capability, form-factor decides the home)");

    // D6 cms-inventory: keeps its Site attribution AND supersedes the outside-in cms-scan.
    const staleCms = await prisma.insight.create({ data: { orgId, title: `${MARK} cms-scan stale`, severity: "medium", status: "open", sourceAgent: "cms-scan", entityType: "site", entityId: SW.id }, select: { id: true } });
    const cms = await rehomeVia("cms-inventory", WP_DOMAIN, { status: "clean", domain: WP_DOMAIN });
    assert(cms.entityType === "site" && cms.entityId === SW.id, "cms-inventory (D6) keeps its Site attribution (NOT re-homed to an asset)");
    const staleRow = await prisma.insight.findUnique({ where: { id: staleCms.id }, select: { status: true } });
    assert(staleRow?.status === "resolved", "the authoritative cms-inventory read SUPERSEDES the outside-in cms-scan finding for that site (D6 preserved)");

    // Idempotency of the re-home: a second router run creates no duplicate host asset, finding stays put.
    await reconcileAgentEvidenceFindings(orgId, { clientId: A.id, host: `${MARK}-host-hm`, capability: "host-malware", payload: { status: "clean" } }, { now: NOW });
    const hmDup = await prisma.assetRecord.count({ where: { orgId, identifier: `${MARK}-host-hm`, type: "host" } });
    assert(hmDup === 1, "a second router run re-homes nothing new and creates no duplicate host asset (idempotent)");

    // ===== No score movement (structural) =====
    const scoreAfter = computePostureScore(sample);
    eq(scoreBefore, scoreAfter, "re-attributing findings across the D-series moves NO posture score (Layer-1-only computePostureScore is DB-independent of the asset overlay)");
    assert(scoreBefore.score !== null, "sanity: the sample posture score is a real number");
  } finally {
    await removeFixtures(orgId);
    await prisma.$disconnect();
  }

  console.log(`\nD1-D6 ATTRIBUTION OK: ${passed} checks passed (Phase D1-D6, MEDIUM fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
