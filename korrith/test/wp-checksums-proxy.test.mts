/*
 * Host-compromise S1 (server side) -- the WordPress core-checksum proxy. Proves:
 *   - the endpoint's auth gate (authenticateAgent): a valid (agentId, credential) is accepted; a wrong
 *     credential, an unknown agent, and a revoked agent are ALL rejected;
 *   - the checksum-fetch HONESTY: a WP.org fetch failure, an unknown version, and an EMPTY checksum map all
 *     return ok:false (never an empty map as success, which would let the agent falsely report CLEAN);
 *   - the route wires auth BEFORE the fetch and returns 401 on an unauthenticated request.
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness (DB-backed): `npx tsx test/wp-checksums-proxy.test.mts` with .env.test loaded.
 */
import { readFileSync } from "node:fs";

import { authenticateAgent, hashCredential } from "@/lib/agents/host-agent";
import { wordpressCoreChecksums, parseChecksums } from "@/lib/agents/wp-checksums";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const MARK = "s1-wp-checksums";
const CRED = "test-scoped-credential-abc";
// A minimal valid Ed25519 SPKI PEM is not needed here (we do not verify a signature); publicKey is a stored
// string on the row and this proxy never reads it.

async function removeFixtures(orgId: string) {
  await prisma.hostAgent.deleteMany({ where: { orgId, host: { startsWith: MARK } } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) fail("no org in the test DB (seed required)");
  const orgId = org!.id;
  await removeFixtures(orgId);

  const freshCache = () => new Map();

  try {
    // ===== 1. AUTH GATE (authenticateAgent, DB-backed) =====
    const agent = await prisma.hostAgent.create({
      data: { orgId, host: `${MARK}-host`, publicKey: "unused-pem", credentialHash: hashCredential(CRED), status: "active", capabilities: ["file-integrity"] },
      select: { id: true },
    });
    const good = await authenticateAgent(agent.id, CRED);
    assert(good.ok, "1: a valid (agentId, credential) authenticates");
    assert(good.ok && good.agent.host === `${MARK}-host`, "1b: the authenticated agent carries its binding (host)");
    assert(!(await authenticateAgent(agent.id, "wrong-credential")).ok, "1c: a WRONG credential is rejected (the gate)");
    assert(!(await authenticateAgent("nonexistent-agent-id", CRED)).ok, "1d: an unknown agentId is rejected");
    // A revoked agent must not authenticate.
    await prisma.hostAgent.update({ where: { id: agent.id }, data: { status: "revoked" } });
    assert(!(await authenticateAgent(agent.id, CRED)).ok, "1e: a REVOKED agent is rejected even with the right credential");

    // ===== 2. CHECKSUM-FETCH HONESTY (wordpressCoreChecksums, injected fetch) =====
    const okBody = { checksums: { "wp-admin/index.php": "d41d8cd98f00b204e9800998ecf8427e", "wp-includes/version.php": "0cc175b9c0f1b6a831c399e269772661" } };
    const okFetch = (async () => ({ ok: true, status: 200, json: async () => okBody })) as unknown as typeof fetch;
    const r1 = await wordpressCoreChecksums("6.4.2", "en_US", { fetchImpl: okFetch, cache: freshCache() });
    assert(r1.ok && Object.keys(r1.checksums).length === 2, "2: a valid WP.org response returns the checksum map");

    // A WP.org fetch failure -> ok:false (the agent routes to unavailable), NEVER a clean-enabling empty map.
    const failFetch = (async () => { throw new Error("network down"); }) as unknown as typeof fetch;
    const r2 = await wordpressCoreChecksums("6.4.2", "en_US", { fetchImpl: failFetch, cache: freshCache() });
    assert(!r2.ok, "2b: a WP.org fetch failure -> ok:false (agent -> unavailable, never a fabricated clean)");

    // A non-200 (unknown version) -> ok:false.
    const notFound = (async () => ({ ok: false, status: 404, json: async () => ({}) })) as unknown as typeof fetch;
    assert(!(await wordpressCoreChecksums("9.9.9", "en_US", { fetchImpl: notFound, cache: freshCache() })).ok, "2c: a non-200 (unknown version) -> ok:false");

    // An EMPTY checksum map returned as 200 -> ok:false (the critical no-false-clean rule).
    const emptyOk = (async () => ({ ok: true, status: 200, json: async () => ({ checksums: {} }) })) as unknown as typeof fetch;
    assert(!(await wordpressCoreChecksums("6.4.2", "en_US", { fetchImpl: emptyOk, cache: freshCache() })).ok, "2d: an EMPTY checksum map is NOT a success (would false-enable clean) -> ok:false");

    // Cache: a second call does not re-fetch (injected fetch counts calls).
    let calls = 0;
    const countingFetch = (async () => { calls++; return { ok: true, status: 200, json: async () => okBody }; }) as unknown as typeof fetch;
    const cache = freshCache();
    await wordpressCoreChecksums("6.4.2", "en_US", { fetchImpl: countingFetch, cache });
    await wordpressCoreChecksums("6.4.2", "en_US", { fetchImpl: countingFetch, cache });
    assert(calls === 1, "2e: the (version, locale) result is cached -- a fleet shares one WP.org fetch, not one per agent");

    // Invalid params never reach the network.
    assert(!(await wordpressCoreChecksums("not-a-version", "en_US", { fetchImpl: failFetch, cache: freshCache() })).ok, "2f: an invalid version is rejected before any fetch");

    // ===== 3. parseChecksums honesty (pure) =====
    assert(parseChecksums({ checksums: {} }, "6.4.2") === null, "3: an empty checksum object parses to null (never an empty success)");
    assert(parseChecksums({ nope: 1 }, "6.4.2") === null, "3b: a malformed response (no checksums) parses to null");
    const nested = parseChecksums({ checksums: { "6.4.2": { "wp-load.php": "d41d8cd98f00b204e9800998ecf8427e" } } }, "6.4.2");
    assert(nested != null && nested["wp-load.php"] === "d41d8cd98f00b204e9800998ecf8427e", "3c: a version-nested response is unwrapped");
    const filtered = parseChecksums({ checksums: { "good.php": "d41d8cd98f00b204e9800998ecf8427e", "bad.php": "not-an-md5" } }, "6.4.2");
    assert(filtered != null && "good.php" in filtered && !("bad.php" in filtered), "3d: non-md5 values are filtered out");

    // ===== 4. the ROUTE wires auth before the fetch and 401s an unauthenticated request (structural) =====
    const routeSrc = readFileSync(new URL("../src/app/api/agents/wp-checksums/route.ts", import.meta.url), "utf8");
    assert(/authenticateAgent\(/.test(routeSrc) && /if \(!auth\.ok\) return NextResponse\.json\([^)]*\{ status: 401 \}/.test(routeSrc), "4: the route authenticates the agent and returns 401 on failure (auth BEFORE any checksum fetch)");
    assert(routeSrc.indexOf("authenticateAgent") < routeSrc.indexOf("wordpressCoreChecksums"), "4b: auth is checked BEFORE the checksum fetch (an unauthenticated request never triggers a WP.org fetch)");

    console.log(`\nWP-CHECKSUMS PROXY (S1) OK: ${passed} checks passed`);
  } finally {
    await removeFixtures(orgId);
    await prisma.$disconnect();
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
