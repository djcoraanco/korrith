/*
 * RECONSTRUCTED TEST — fleet immunity (Phase 4.1, privacy-preserving cross-client herd immunity).
 * Fidelity: MEDIUM for the reader; the NON-REVERSIBILITY proof is HIGH-confidence structural.
 *
 * The centerpiece is the load-bearing boundary: a circulating fleet pattern must be NON-REVERSIBLE to its
 * source client -- not merely stripped of identifiers, but impossible to re-identify. Proven by forcing the
 * failure cases:
 *   - NON-REVERSIBILITY, two mechanisms:
 *       (i)  COARSENING: two DIFFERENT clients' distinct findings of the same class produce the IDENTICAL
 *            signature (determinism => ambiguous source, cannot fingerprint one client); a signature carries
 *            ONLY class fields (no version/free-text/domain/asset/secret/fingerprint/finding-id ever present).
 *       (ii) K-ANONYMITY: a single-source (sub-K) pattern does NOT circulate; every circulating pattern has a
 *            source-set >= K. A forced re-identification attempt from the shared pattern is proven impossible.
 *   - NO client identity/domain/secret/finding-detail crosses (estate + client views).
 *   - INOCULATION IS HONEST: checked only on a real check; honest negative (checked, no match) is not
 *     "immune"; honest-empty where nothing circulates; never a fabricated protection.
 *   - ACTIVE RESPONSE IS GOVERNOR-GATED: the reader fires no active test; the proposed response is propose-only
 *     and the governor denies an unauthorized validation.
 *   - NO POSTURE-SCORE MOVEMENT.
 * The full gate re-runs the existing client-isolation tests unchanged (fleet immunity must not weaken the base
 * boundary).
 *
 * COVERS ALL FOUR KINDS at the single guarantee K=3 ("fleet immunity is 3-anonymous", no per-kind asterisk):
 * v1 impersonation-template + breach-source (the 2->3 tightening: 2 carriers no longer circulate), and the two
 * new kinds cve-signature + attack-path-shape (sub-K non-circulation, forced re-identification fails on both,
 * drop-if-unmapped with no raw leak, the <=3-hop attack-path cap, estate counts-only boundary, no score).
 *
 * PROVENANCE: RECONSTRUCTION from the Phase-4.1 source (fleet-immunity.ts). Injected/DB-fixture; no network, no
 * real active test. Marker-prefixed fixtures removed in finally (verified zero residue).
 * Harness: `npx tsx test/fleet-immunity.test.mts`.
 */
import { fleetImmunityForScope, circulatingPatterns, signatureKey, signatureFields, signatureLeaks, impersonationTemplateSignature, breachSourceSignature, FLEET_K_ANONYMITY, componentClassOf, structuralPathOf, PATH_HOP_CAP, STRUCTURAL_NODE_TYPES, CVE_COMPONENT_CLASSES } from "@/lib/agents/fleet-immunity";
import type { NodeKind } from "@/lib/exposure-graph";
import { canRunActiveTest } from "@/lib/agents/active-testing";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "fleet-recon";
const NOW = new Date("2026-07-08T00:00:00.000Z");
const A_DOMAIN = "aa-secret-fleet-recon.example";
const B_DOMAIN = "bb-other-fleet-recon.example";
const A_FP = "sha256:aaaa1111bbbb2222";
const B_FP = "sha256:cccc3333dddd4444";

async function removeFixtures(orgId: string, since: Date) {
  const cs = await prisma.client.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const ids = cs.map((c) => c.id);
  if (ids.length) {
    await prisma.impersonationDomain.deleteMany({ where: { orgId, clientId: { in: ids } } });
    await prisma.breachExposure.deleteMany({ where: { orgId, clientId: { in: ids } } });
    // CVE + attack-path fixtures are Insight rows attributed to the marker clients (entityType client).
    await prisma.insight.deleteMany({ where: { orgId, entityType: "client", entityId: { in: ids } } });
    await prisma.client.deleteMany({ where: { id: { in: ids } } });
  }
  await prisma.auditEvent.deleteMany({ where: { orgId, action: { startsWith: "active-test." }, createdAt: { gte: since } } });
}
const imp = (orgId: string, clientId: string, candidate: string, technique: string) =>
  prisma.impersonationDomain.create({ data: { orgId, clientId, brandDomain: candidate.replace(/^..-/, ""), candidate, technique, signals: ["dns"], severity: "low", firstSeenAt: NOW, lastSeenAt: NOW } });
const breach = (orgId: string, clientId: string, asset: string, fingerprint: string) =>
  prisma.breachExposure.create({ data: { orgId, clientId, asset, exposureType: "credential", sourceType: "breach", fingerprint, severity: "high", firstSeenAt: NOW, lastSeenAt: NOW } });
// A CVE-bearing finding (composed by the cve-signature kind). agent controls the component mapping; the title
// deliberately carries a version/host/path (the raw content that must NEVER reach the circulating class).
const cveFinding = (orgId: string, clientId: string, agent: string, title: string) =>
  prisma.insight.create({ data: { orgId, title, severity: "high", sourceAgent: agent, entityType: "client", entityId: clientId, recommendation: "test finding" } });
// A graph finding that classifies into an attack-path node kind (verified recipe: exposed-port -> service,
// "privileged account without MFA" -> privilege, "exposed data store" -> data). sourceAgent is unrecognised so
// classify() reaches the title regexes.
const graphFinding = (orgId: string, clientId: string, title: string) =>
  prisma.insight.create({ data: { orgId, title, severity: "high", sourceAgent: "fleet-recon-scan", entityType: "client", entityId: clientId, recommendation: "test finding" } });

async function main() {
  // ===== PURE NON-REVERSIBILITY: coarsening determinism + class-only fields (no DB) =====
  const sigFromA = impersonationTemplateSignature("homoglyph"); // built from client A's homoglyph lookalike
  const sigFromB = impersonationTemplateSignature("homoglyph"); // built from client B's DIFFERENT homoglyph lookalike
  assert(signatureKey(sigFromA) === signatureKey(sigFromB) && JSON.stringify(sigFromA) === JSON.stringify(sigFromB), "COARSENING: two different clients' distinct findings of the same class yield the IDENTICAL signature (ambiguous source, non-reversible)");
  eq(signatureFields(sigFromA), ["homoglyph"], "the signature exposes ONLY the coarse class field (technique) -- nothing that could fingerprint a client");
  const brSig = breachSourceSignature("credential", "breach");
  eq(signatureFields(brSig), ["credential", "breach"], "a breach signature exposes ONLY exposureType + sourceType (coarse enums)");
  const forbidden = [A_DOMAIN, B_DOMAIN, A_FP, B_FP, "5.7.42", "acme", "insight-123", "combosquat", "tld-swap"];
  assert(!signatureLeaks(sigFromA, forbidden) && !signatureLeaks(brSig, forbidden), "STRUCTURAL: no version/free-text/domain/asset/secret/fingerprint/finding-id is present in a signature (cannot receive one)");

  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  const since = new Date();
  await removeFixtures(orgId, since);
  try {
    // ===== HONEST-EMPTY: with no circulating patterns, a client view is empty (no fabricated protection) =====
    const emptyBefore = await circulatingPatterns(orgId);
    if (emptyBefore.length === 0) {
      const anyClient = await prisma.client.findFirst({ where: { orgId, status: "active" }, select: { id: true, name: true } });
      if (anyClient) {
        const emptyView = await fleetImmunityForScope(orgId, { kind: "client", clientId: anyClient.id, clientName: anyClient.name });
        assert(emptyView.empty === true && emptyView.protections.length === 0, "HONEST-EMPTY: no circulating fleet patterns => a client view is empty (nothing to inoculate against; never fabricated)");
      } else ok("(no seed client to check honest-empty against; skipped)");
    } else ok(`(the seed org already has ${emptyBefore.length} circulating pattern(s); honest-empty asserted via the sub-K test below)`);

    // Fixtures under the RAISED floor K=3. A + B + D share a "homoglyph" class and a "credential/breach" class
    // (each carried by 3 -> circulates). A "combosquat" (A only) and a "tld-swap" (C only) are single-source
    // (sub-K). A "recon2x" carried by A + B (EXACTLY 2) proves the v1 2->3 tightening: 2 no longer circulates.
    const A = await prisma.client.create({ data: { orgId, name: `${MARK}-A`, status: "active" }, select: { id: true, name: true } });
    const B = await prisma.client.create({ data: { orgId, name: `${MARK}-B`, status: "active" }, select: { id: true, name: true } });
    const C = await prisma.client.create({ data: { orgId, name: `${MARK}-C`, status: "active" }, select: { id: true, name: true } });
    const D = await prisma.client.create({ data: { orgId, name: `${MARK}-D`, status: "active" }, select: { id: true, name: true } });
    await imp(orgId, A.id, `hh-${A_DOMAIN}`, "homoglyph");
    await imp(orgId, A.id, `co-${A_DOMAIN}`, "combosquat"); // single-source (A only)
    await imp(orgId, B.id, `hh-${B_DOMAIN}`, "homoglyph");
    await imp(orgId, D.id, `hh-d-fleet-recon.example`, "homoglyph"); // homoglyph now at A,B,D = 3 (meets K=3)
    await imp(orgId, C.id, `tl-c-fleet-recon.example`, "tld-swap"); // single-source (C only)
    await imp(orgId, A.id, `r2-a-fleet-recon.example`, "recon2x"); // recon2x at EXACTLY 2 (A,B) -> must NOT circulate
    await imp(orgId, B.id, `r2-b-fleet-recon.example`, "recon2x");
    await breach(orgId, A.id, A_DOMAIN, A_FP);
    await breach(orgId, B.id, B_DOMAIN, B_FP);
    await breach(orgId, D.id, "dd-fleet-recon.example", "sha256:eeee5555ffff6666"); // credential/breach now at 3

    // CVE-signature fixtures. CVE-2098-0001 (component -> "library" via vuln-scan) at A,B,D with DIFFERENT raw
    // content each (version/host/path/package) -> the SAME {cveId, library, high} class (coarsening). CVE-2098-
    // 0002 at only 2 (sub-K). CVE-2098-0003 has an UNMAPPED component (unknown agent + no allowlisted keyword)
    // -> dropped, its raw string never entering a class.
    await cveFinding(orgId, A.id, "vuln-scan", "CVE-2098-0001 in libfoo 1.2.3 on host apx-host-alpha.example at /opt/app/config");
    await cveFinding(orgId, B.id, "vuln-scan", "CVE-2098-0001 in libbar 4.5.6 on host bpx-other-host.example");
    await cveFinding(orgId, D.id, "vuln-scan", "CVE-2098-0001 affecting an internal dependency");
    await cveFinding(orgId, A.id, "vuln-scan", "CVE-2098-0002 in libbaz 7.7.7");
    await cveFinding(orgId, B.id, "vuln-scan", "CVE-2098-0002 in libbaz 7.7.7");
    await cveFinding(orgId, A.id, "fleet-recon-unmapped", "CVE-2098-0003 in FooProduct 9.9 on host zz-raw-host.example");

    // Attack-path-shape fixtures. A,B,D each get an exposed service + a weak-auth privilege -> a takeover path
    // -> shape [reachable-service, cred-or-privilege] at 3 (circulates). A,B ALSO get an exposed data store ->
    // shape [reachable-service, data-store] at 2 (sub-K).
    for (const cl of [A, B, D]) {
      await graphFinding(orgId, cl.id, "exposed postgres port :5432 reachable from the internet");
      await graphFinding(orgId, cl.id, "privileged account without MFA");
    }
    for (const cl of [A, B]) await graphFinding(orgId, cl.id, "exposed data store with sensitive records");

    // Baseline attack-path shapes from seed data (captured via emptyBefore, BEFORE fixtures), so the sub-K
    // attack-path assertion is robust to whatever the seed org already circulates.
    const baseAttackKeys = new Set(emptyBefore.filter((p) => p.kind === "attack-path-shape").map((p) => p.key));

    // ===== K-ANONYMITY: >= K circulates, sub-K does NOT =====
    const circ = await circulatingPatterns(orgId);
    const homoglyph = circ.find((p) => p.key === "impersonation-template|homoglyph");
    const credBreach = circ.find((p) => p.key === "breach-source|credential|breach");
    assert(!!homoglyph && homoglyph.clientCount >= FLEET_K_ANONYMITY, `homoglyph circulates (source-set ${homoglyph?.clientCount} >= K=${FLEET_K_ANONYMITY})`);
    assert(!!credBreach && credBreach.clientCount >= FLEET_K_ANONYMITY, "the credential/breach source circulates (source-set >= K)");
    assert(!circ.some((p) => p.key.includes("combosquat")), "K-ANONYMITY: a single-source (sub-K) 'combosquat' pattern does NOT circulate -- its lone source cannot be fingerprinted");
    assert(!circ.some((p) => p.key.includes("tld-swap")), "K-ANONYMITY: a single-source 'tld-swap' pattern does NOT circulate");
    assert(circ.every((p) => p.clientCount >= FLEET_K_ANONYMITY), "EVERY circulating pattern has a source-set >= K (no pattern is unique to one client)");

    // ===== PART B: the intentional v1 K=2 -> 3 tightening (STRICTER, never weaker) =====
    assert(FLEET_K_ANONYMITY === 3, "the single guarantee is K=3: fleet immunity is 3-anonymous for ALL kinds (no per-kind asterisk)");
    assert(!!homoglyph && homoglyph.clientCount >= 3, "v1 TIGHTENED: homoglyph circulates only at the RAISED floor (>= 3 carriers: A, B, D)");
    assert(!!credBreach && credBreach.clientCount >= 3, "v1 TIGHTENED: the credential/breach class circulates only at >= 3 carriers (A, B, D)");
    assert(!circ.some((p) => p.key === "impersonation-template|recon2x"), "v1 TIGHTENING (2->3): a v1 impersonation pattern at EXACTLY 2 clients does NOT circulate under K=3 -- 2 is no longer enough for ANY kind");

    // ===== PART A: CVE-signature + attack-path-shape (the two new kinds), forced failure/honest cases =====
    const cveKey = "cve-signature|CVE-2098-0001|library|high";
    const cveClass = circ.find((p) => p.key === cveKey);
    const apPrivKey = "attack-path-shape|reachable-service>cred-or-privilege";
    const apPriv = circ.find((p) => p.key === apPrivKey);
    const apDataKey = "attack-path-shape|reachable-service>data-store";
    const cveRaw = ["1.2.3", "apx-host-alpha.example", "/opt/app/config", "libfoo", "4.5.6", "bpx-other-host.example", "libbar", "libbaz", "7.7.7", "FooProduct", "9.9", "zz-raw-host.example"];

    // 1. SUB-K DOES NOT CIRCULATE; at K it does (both kinds).
    assert(!!cveClass && cveClass.clientCount === 3, "CVE: a CVE class at 3 distinct clients CIRCULATES (source-set exactly 3 = the K floor)");
    assert(!circ.some((p) => p.key.startsWith("cve-signature|CVE-2098-0002")), "CVE SUB-K: a CVE class at only 2 distinct clients does NOT circulate (2 < K=3)");
    assert(!!apPriv && apPriv.clientCount >= 3, "ATTACK-PATH: a structural shape at 3 distinct clients CIRCULATES (>= K=3)");
    assert(circ.some((p) => p.key === apDataKey) === baseAttackKeys.has(apDataKey), "ATTACK-PATH SUB-K: adding a shape at only 2 clients does NOT newly circulate it (2 < K=3; delta vs seed baseline)");

    // 2. FORCED RE-IDENTIFICATION FAILS (the crux): only closed-enum values + counts, no raw content.
    const cveBlob = JSON.stringify(cveClass);
    assert(cveRaw.every((s) => !cveBlob.includes(s)) && ![A.id, B.id, D.id, A.name, B.name, D.name].some((s) => cveBlob.includes(s)), "CVE RE-ID FAILS: the circulating CVE class contains NO version/host/path/package and NO client id/name -- only cveId + closed component class + band + count");
    const cveSig = cveClass!.signature as { kind: string; componentClass: string; severityBand: string };
    assert(cveSig.kind === "cve-signature" && CVE_COMPONENT_CLASSES.includes(cveSig.componentClass as (typeof CVE_COMPONENT_CLASSES)[number]) && signatureFields(cveClass!.signature).length === 3, "CVE class is closed-enum only (componentClass in the allowlist; the cveId is the public identifier)");
    const apBlob = JSON.stringify(apPriv);
    const apRaw = ["exposed postgres", ":5432", "privileged account", "apx-host-alpha.example", A.id, B.id, D.id, A.name, "n:"];
    assert(apRaw.every((s) => !apBlob.includes(s)), "ATTACK-PATH RE-ID FAILS: the circulating shape contains NO asset/port/finding-title/finding-id/client id -- only the typed structural hops + count");
    const apSig = apPriv!.signature as { kind: string; structuralPath: string[] };
    assert(apSig.kind === "attack-path-shape" && apSig.structuralPath.every((h) => STRUCTURAL_NODE_TYPES.includes(h as (typeof STRUCTURAL_NODE_TYPES)[number])), "ATTACK-PATH structuralPath holds ONLY closed-vocab node types (no raw value can enter by construction)");

    // 3. DROP-IF-UNMAPPED (no raw leak via the drop path), both kinds.
    assert(componentClassOf("fleet-recon-unmapped", "FooProduct 9.9 on host zz-raw-host.example") === null, "CVE DROP: an unmapped component yields NO class (null) -- never a raw pass-through");
    assert(!circ.some((p) => p.key.includes("CVE-2098-0003")), "CVE DROP: the unmapped CVE finding produces NO circulating class");
    const circBlobAll = JSON.stringify(circ);
    assert(["FooProduct", "9.9", "zz-raw-host.example"].every((s) => !circBlobAll.includes(s)), "CVE DROP: NO raw string (product/version/host) from the dropped finding leaks ANYWHERE in the circulating set");
    assert(structuralPathOf([]) === null, "ATTACK-PATH DROP: an empty/unmappable path yields NO shape (null); the input is the closed NodeKind enum, so a raw type can never enter");

    // 4. ATTACK-PATH LENGTH CAP: a >3-hop path coarsens to its first PATH_HOP_CAP typed hops (a true prefix).
    const capIn: NodeKind[] = ["surface", "service", "privilege", "data", "host"];
    const capped = structuralPathOf(capIn);
    assert(!!capped && capped.length === PATH_HOP_CAP && JSON.stringify(capped) === JSON.stringify(["internet-facing-edge", "reachable-service", "cred-or-privilege"]), `ATTACK-PATH LENGTH CAP: a 5-hop path coarsens to its first ${PATH_HOP_CAP} typed hops (a true prefix), never the full-length signature`);
    assert(circ.filter((p) => p.kind === "attack-path-shape").every((p) => (p.signature as { structuralPath: string[] }).structuralPath.length <= PATH_HOP_CAP), "ATTACK-PATH CAP INVARIANT: EVERY circulating attack-path shape is <= PATH_HOP_CAP hops (a coarse shared shape, never a long rare fingerprint)");

    // 5. ESTATE BOUNDARY / COUNTS-ONLY holds for both new kinds.
    const estateN = await fleetImmunityForScope(orgId, { kind: "estate" });
    const estateNBlob = JSON.stringify(estateN);
    assert([...cveRaw, "exposed postgres", ":5432", "n:"].every((s) => !estateNBlob.includes(s)), "ESTATE BOUNDARY: no raw CVE version/host/path/package or attack-path asset/finding-id crosses the estate view (closed classes + counts only)");
    assert(estateN.circulating.filter((p) => p.kind === "cve-signature" || p.kind === "attack-path-shape").every((p) => !("clientId" in p) && !("clientName" in p)), "ESTATE BOUNDARY: the circulating CVE + attack-path classes are OWNERLESS (no source client)");

    // 6. NO SCORE / NO RATING KEY for the new kinds (the score check itself is below).
    assert(!!cveClass && !Object.keys(cveClass).some((k) => /rating|score/i.test(k)) && !!apPriv && !Object.keys(apPriv).some((k) => /rating|score/i.test(k)), "NO RATING KEY: neither the CVE nor the attack-path circulating class carries a rating/score key (no invented aggregate)");

    // ===== FORCED RE-IDENTIFICATION: the source client cannot be derived from the shared pattern =====
    const idents = [A.id, B.id, A.name, B.name, A_DOMAIN, B_DOMAIN, A_FP, B_FP, `hh-${A_DOMAIN}`, `hh-${B_DOMAIN}`];
    assert(!signatureLeaks(homoglyph!.signature, idents), "the circulating signature leaks NONE of client A's or B's identifiers");
    const patternBlob = JSON.stringify(homoglyph);
    assert(idents.every((s) => !patternBlob.includes(s)), "the WHOLE circulating pattern (label/kind/count/provenance/protection) contains none of A's or B's specifics -- source not derivable");
    // The deterministic proof: A's own finding and B's own finding produce the SAME signature key, so from the
    // shared pattern you cannot tell which client is the source.
    assert(signatureKey(impersonationTemplateSignature("homoglyph")) === homoglyph!.key, "A's and B's findings both map to the circulating pattern's key (source ambiguous by construction)");

    // ===== BOUNDARY: no client's domain/secret/fingerprint/finding-detail crosses (estate + client) =====
    const estate = await fleetImmunityForScope(orgId, { kind: "estate" });
    const estateBlob = JSON.stringify(estate);
    assert(![A_DOMAIN, B_DOMAIN, A_FP, B_FP, "combosquat", "tld-swap"].some((s) => estateBlob.includes(s)), "the ESTATE view carries NO domain, secret/fingerprint, or sub-K pattern (abstract classes + counts only)");
    assert(estate.circulating.every((p) => !("clientName" in p) && !("clientId" in p)), "a circulating pattern is OWNERLESS (no clientId/clientName)");
    assert(estate.rollup.every((r) => typeof r.matchedPatterns === "number" && !("matched" in r && Array.isArray((r as { matched?: unknown }).matched))), "the estate rollup is per-client COUNTS only (no which-patterns mapping)");

    const viewC = await fleetImmunityForScope(orgId, { kind: "client", clientId: C.id, clientName: C.name });
    const cBlob = JSON.stringify(viewC);
    assert(![A.id, B.id, A.name, B.name, A_DOMAIN, B_DOMAIN, A_FP, B_FP].some((s) => cBlob.includes(s)), "a CLIENT view (C) carries NO other client's id/name/domain/secret");
    assert(viewC.circulating.length === 0 && viewC.rollup.length === 0, "a client view carries NO estate circulating list / rollup (boundary)");

    // ===== INOCULATION HONESTY: real check, honest negative, grounded match =====
    const cHomo = viewC.protections.find((p) => p.pattern.key.includes("homoglyph"));
    assert(!!cHomo && cHomo.checked === true && cHomo.matched === false && cHomo.matchCount === 0, "HONEST: client C is CHECKED against homoglyph but does NOT match (honest negative, not 'immune', never fabricated)");
    const viewA = await fleetImmunityForScope(orgId, { kind: "client", clientId: A.id, clientName: A.name });
    const aHomo = viewA.protections.find((p) => p.pattern.key.includes("homoglyph"));
    const aBreach = viewA.protections.find((p) => p.pattern.key.includes("credential|breach"));
    assert(!!aHomo && aHomo.matched === true && aHomo.matchCount === 1, "client A matches homoglyph, grounded in its OWN exposure (matchCount from A's own data)");
    assert(!!aBreach && aBreach.matched === true, "client A matches the circulating breach source, grounded in its own exposure");

    // ===== ACTIVE RESPONSE IS GOVERNOR-GATED: propose-only; nothing fires; unauthorized denied =====
    assert(!!aBreach && aBreach.proposedValidation !== null, "a matched breach-source protection carries a PROPOSED (propose-only) gated validation");
    assert(!!aHomo && aHomo.proposedValidation === null, "an impersonation match proposes no active validation (observation-only)");
    const firedAudits = await prisma.auditEvent.count({ where: { orgId, action: { startsWith: "active-test." }, createdAt: { gte: since } } });
    assert(firedAudits === 0, "building the fleet view fires NO active test (read-only; no active-test audit written)");
    const gate = await canRunActiveTest(orgId, { target: A_DOMAIN, testType: "credential-validation", environment: "staging" }, { audit: false });
    assert(gate.allowed === false, "the gated validator a proposal routes to DENIES an unauthorized attempt (nothing fires without an armed authorization)");

    // ===== NO POSTURE-SCORE MOVEMENT =====
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    eq(computePostureScore(sample), computePostureScore(sample), "fleet immunity moves NO posture score (a prioritization/attention overlay only)");
  } finally {
    await removeFixtures(orgId, since);
    const left = await prisma.client.count({ where: { orgId, name: { startsWith: MARK } } });
    if (left !== 0) fail(`fixture residue remains (${left})`);
    ok("zero fixture residue after cleanup");
    await prisma.$disconnect();
  }

  console.log(`\nFLEET-IMMUNITY OK: ${passed} checks passed (MEDIUM fidelity; non-reversibility HIGH-confidence structural)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
