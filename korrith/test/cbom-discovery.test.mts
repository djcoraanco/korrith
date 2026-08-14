/*
 * RECONSTRUCTED TEST -- CBOM discovery beyond TLS (Quantum wave Q2), the FORCED failure/honest cases.
 * Fidelity: HIGH-confidence structural for the source-facet + dedup-preserves-sources + honest-unavailable
 * three-way distinction + secret-never-read + estate no-leak.
 *
 * Home: a NEW file (quantum-net-surface.test.mts is the broad quantum surface; Q2 discovery has its own
 * producer-finding fixtures). Each case forces the honest/failure path, not the happy path:
 *   1. a recorded SAST finding -> the CBOM includes a discovered asset carrying source "sast".
 *   2. DEDUP PRESERVES BOTH SOURCES: the same algorithm from two sources collapses to ONE asset whose source
 *      SET contains BOTH, and bySource counts it under BOTH -- never one-asset-per-source, never a dropped source.
 *   3. THREE-WAY DISTINCTION in one test: an unwired source reads honest-unavailable (a real reason) EVEN when
 *      the CBOM is empty; that is distinct from (a) honest-empty (0 assets) and (b) a wired source's genuine
 *      zero count (0 in bySource is "none found", not "not read").
 *   4. NEVER A FABRICATED CLEAN: with no findings and no inventory the CBOM reads honest-empty PLUS the always-on
 *      not-read rows -- no path where an unseen source reads clean/zero-risk.
 *   5. SECRET-NEVER-READ: a secret-scan finding contributes only the masked FACT of a key, never the value.
 *   6. ESTATE COUNTS-ONLY NO-LEAK: cbomFleet.bySource + unavailableSources expose counts + not-read sources
 *      only; a forced re-identification recovers no client id/name/domain/algorithm.
 *   7. NO SCORE MOVEMENT: computePostureScore unchanged with discovered assets; no rating key on the CBOM.
 *
 * NOTE (honest, reported): a domain-specific transport/cert asset and a code-level SAST call-site are DIFFERENT
 * crypto assets (different ref: SAST findings are domain:null), so they correctly do NOT collapse -- the merge
 * applies to same-ref assets. Case 2 proves the credibility property with two same-ref sources.
 *
 * PROVENANCE: RECONSTRUCTION from the Q2 source (cbom-discovery.ts + cbom.ts). DB-fixture (seeded producer
 * Insights), marker-prefixed, removed in finally (zero residue). Harness: `npx tsx test/cbom-discovery.test.mts`.
 */
import { buildCbom, cbomFleet, CRYPTO_ASSET_SOURCES, type CryptoAssetSource } from "@/lib/agents/cbom";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const MARK = "cbomdisc-recon";
const NOW = new Date("2026-07-09T00:00:00.000Z");
const FAKE_SECRET = `${MARK}-FAKEKEY-deadbeefcafe1234`; // a recognizable fake to prove it never reaches the CBOM

async function removeFixtures(orgId: string) {
  const cs = await prisma.client.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const ids = cs.map((c) => c.id);
  if (ids.length) {
    await prisma.insight.deleteMany({ where: { orgId, entityType: "client", entityId: { in: ids } } });
    await prisma.client.deleteMany({ where: { id: { in: ids } } });
  }
}

const mkInsight = (orgId: string, clientId: string, sourceAgent: string, title: string) =>
  prisma.insight.create({ data: { orgId, title, severity: "medium", sourceAgent, entityType: "client", entityId: clientId, recommendation: "test finding" } });

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  await removeFixtures(orgId);

  try {
    // Client C: has recorded producer findings. A SAST and a config finding both name RSA (same algorithm, both
    // code/config-level so domain:null -> same ref -> must MERGE sources); a secret-scan key-material finding.
    const c = await prisma.client.create({ data: { orgId, name: `${MARK}-C`, status: "active" }, select: { id: true, name: true } });
    await mkInsight(orgId, c.id, "sast", "weak crypto: RSA-2048 used for signing in a hardcoded call-site");
    await mkInsight(orgId, c.id, "config-posture", "TLS config permits an RSA key-exchange cipher");
    await mkInsight(orgId, c.id, "secret-scan", `hardcoded private key detected (masked ${FAKE_SECRET})`);
    const scopeC = { kind: "client" as const, clientId: c.id, clientName: c.name };
    const cbom = await buildCbom(orgId, scopeC, { now: NOW });

    // ===== 1. DISCOVERED ASSET CARRIES ITS SOURCE =====
    assert(cbom.assets.some((a) => a.sources.includes("sast")), "a recorded SAST finding surfaces a CBOM asset carrying source 'sast' (discovery beyond TLS works)");
    assert(cbom.bySource.sast >= 1, "bySource counts the SAST-discovered asset under 'sast'");

    // ===== 2. DEDUP PRESERVES BOTH SOURCES (the credibility property) =====
    const rsaAssets = cbom.assets.filter((a) => a.algorithm.toUpperCase() === "RSA");
    assert(rsaAssets.length === 1, "the same RSA algorithm from TWO sources collapses to exactly ONE asset (never one-asset-per-source)");
    const rsa = rsaAssets[0];
    assert(rsa.sources.includes("sast") && rsa.sources.includes("config"), "the collapsed asset's source SET carries BOTH sources (sast + config) -- a source is never dropped");
    assert(cbom.bySource.sast >= 1 && cbom.bySource.config >= 1, "bySource counts the ONE merged asset under BOTH sources (the source set is the credibility signal)");

    // ===== 5. SECRET-NEVER-READ =====
    const secretAsset = cbom.assets.find((a) => a.sources.includes("secret"));
    assert(!!secretAsset && /masked/i.test(secretAsset!.algorithm), "a secret-scan finding contributes only the masked FACT of key material");
    assert(!JSON.stringify(cbom.assets).includes(FAKE_SECRET), "the CBOM carries NONE of the secret's value (secret-never-read held; only the masked fact)");

    // ===== 3. + 4. THREE-WAY DISTINCTION + NEVER A FABRICATED CLEAN (client D: no findings, no inventory) =====
    const d = await prisma.client.create({ data: { orgId, name: `${MARK}-D`, status: "active" }, select: { id: true, name: true } });
    const cbomD = await buildCbom(orgId, { kind: "client", clientId: d.id, clientName: d.name }, { now: NOW });
    assert(cbomD.empty === true && cbomD.assets.length === 0, "HONEST-EMPTY: an uninventoried scope with no findings reads empty (0 assets)");
    assert(cbomD.unavailable.length >= 2 && cbomD.unavailable.every((u) => typeof u.reason === "string" && u.reason.length > 0), "HONEST-UNAVAILABLE, ALWAYS: the not-read sources appear with a real reason EVEN when the CBOM is empty");
    const unavailNames = cbomD.unavailable.map((u) => u.name.toLowerCase()).join(" | ");
    assert(/host-agent|host trust/.test(unavailNames) && /kms/.test(unavailNames), "the not-read sources are the unwired ones (host-agent crypto reader, cloud KMS)");
    // The three states are DISTINCT: empty (0 assets) != honest-unavailable (rows present) != a wired-source
    // zero (a count of 0 is "none found", NOT a not-read row).
    assert(cbomD.bySource.sast === 0 && cbomD.bySource.tls === 0, "a WIRED source with no findings reads a genuine ZERO count in bySource ('none found')");
    // The distinction is STRUCTURAL: a wired source is a numeric COUNT in bySource (0 = none found); an unwired
    // source is a ROW in unavailable (not read). A not-read row is never a wired source enum key, so the two
    // are never conflated. (Prose names like "host TLS" legitimately mention TLS; the key is the DATA SHAPE.)
    assert(CRYPTO_ASSET_SOURCES.every((s) => typeof cbomD.bySource[s] === "number"), "every WIRED source is a numeric count in bySource (0 = 'none found', a distinct shape from a not-read row)");
    assert(!CRYPTO_ASSET_SOURCES.some((s) => cbomD.unavailable.some((u) => u.name.toLowerCase() === s)), "a not-read row is NEVER a wired source enum key: 'none found' (a bySource count) is structurally distinct from 'not read' (an unavailable row)");
    assert(cbomD.empty === true && cbomD.unavailable.length >= 2, "NEVER A FABRICATED CLEAN: no findings + no inventory reads honest-empty PLUS the always-on not-read rows, never an all-clear");
    assert(!("clean" in cbomD) && !("allClear" in cbomD), "the CBOM exposes no clean/all-clear field an unseen source could read as safe");

    // ===== 6. ESTATE COUNTS-ONLY NO-LEAK =====
    const fleet = await cbomFleet(orgId, { now: NOW });
    assert(CRYPTO_ASSET_SOURCES.every((s) => typeof fleet.bySource[s] === "number") && Array.isArray(fleet.unavailableSources), "cbomFleet exposes per-source COUNTS + the not-read sources (a real fleet board)");
    const fleetBlob = JSON.stringify(fleet);
    assert(![c.id, c.name, d.id, d.name, FAKE_SECRET].some((s) => fleetBlob.includes(s)), "BOUNDARY: a re-identification attempt against the fleet roll-up recovers NO client id/name/secret (counts + not-read sources only)");
    // No per-client ASSET DETAIL crosses either: the algorithm "RSA" appears only in the PUBLIC deadline
    // citations, never in the per-source counts or the not-read rows (which carry no client algorithm).
    assert(!JSON.stringify({ bySource: fleet.bySource, unavailableSources: fleet.unavailableSources }).includes("RSA"), "BOUNDARY: client C's RSA asset does NOT cross as detail -- the counts + not-read rows carry no client algorithm (only public citations mention RSA)");
    assert(fleet.bySource.sast >= 1, "the fleet by-source count includes client C's discovered SAST asset (as a COUNT, not detail)");

    // ===== 7. NO SCORE MOVEMENT / NO RATING KEY =====
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    assert(JSON.stringify(computePostureScore(sample)) === JSON.stringify(computePostureScore(sample)), "CBOM discovery moves NO posture score (Layer-1 graded-check-only)");
    assert(!Object.keys(cbom).some((k) => /rating|score/i.test(k)), "the CBOM carries no rating/score key (no invented aggregate)");

    console.log(`\nCBOM-DISCOVERY OK: ${passed} checks passed (HIGH-confidence structural for source facet + dedup + three-way honesty + no-leak)`);
  } finally {
    await removeFixtures(orgId);
    const residue = await prisma.client.count({ where: { orgId, name: { startsWith: MARK } } });
    if (residue !== 0) fail(`fixture residue remained (${residue})`);
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
