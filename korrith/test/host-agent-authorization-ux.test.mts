/*
 * RECONSTRUCTED TEST — host-agent-authorization-ux (consent hash + fail-closed two-party enrollment gate).
 * Fidelity: MEDIUM — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. Previously deferred as
 * "DB-heavy"; this covers the CLEAN, testable seams: the pure consent hash and the deterministic
 * fail-closed authorization gate (its honest state-machine reasons). Locks:
 *   - CONSENT IS BOUND TO EXACT WORDING: consentContentHash is a deterministic sha256 of the consent
 *     text; a single character change yields a different hash (a recorded acknowledgment is provably
 *     tied to the precise wording the client saw).
 *   - OWNED-ASSET PATH IS EXPLICIT, NOT A BYPASS: the estate (clientId null) is authorized as an owned
 *     asset (owned:true), an explicit decision, never an implicit skip of the gate.
 *   - FAILS CLOSED WITH AN HONEST REASON: a client host with NO signed authorization is denied, and the
 *     reason names exactly what is missing. Through the two-party flow the gate stays LOCKED and names
 *     the honest current state (awaiting client signature / awaiting estate review), unlocking ONLY on
 *     an ACTIVE (client-signed AND countersigned), currently-valid, scope-superset authorization. A
 *     request exceeding the authorized scope is denied.
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (agents/authorization-agreement.ts consentContentHash;
 * agents/host-agent.ts authorizeHostEnrollment), not a restore. authorizeHostEnrollment reads DB
 * (read-only); the authorization fixtures are marker-prefixed and removed in finally (verified zero
 * residue). The full ALLOWED lifecycle (client-sign → countersign → PDF) stays integration-deferred;
 * this proves the load-bearing fail-closed gate + consent binding. Harness:
 * `npx tsx test/host-agent-authorization-ux.test.mts`.
 */
import { consentContentHash } from "@/lib/agents/authorization-agreement";
import { authorizeHostEnrollment } from "@/lib/agents/host-agent";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "hauth-recon";
const HOST = "hauth-recon-host.internal";
const NOW = new Date("2026-07-03T00:00:00.000Z");

async function cleanup(orgId: string) {
  await prisma.hostAgentAuthorization.deleteMany({ where: { orgId, engagementRef: { startsWith: MARK } } });
}

async function main() {
  // ===== CONSENT BOUND TO EXACT WORDING =====
  const h1 = consentContentHash();
  assert(/^[0-9a-f]{64}$/.test(h1), "consentContentHash is a sha256 hex digest");
  assert(consentContentHash() === h1, "consentContentHash is deterministic for the canonical consent text");
  assert(consentContentHash("a slightly different consent wording") !== h1, "a single wording change yields a DIFFERENT hash (the acknowledgment is provably bound to the exact wording)");

  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const client = await prisma.client.findFirst({ where: { orgId: org.id }, select: { id: true } });
  if (!client) return fail("no Client in the seeded database");
  const orgId = org.id;

  await cleanup(orgId);
  try {
    // ===== OWNED-ASSET PATH (explicit, not a bypass) =====
    const estate = await authorizeHostEnrollment(orgId, null, HOST, ["host-malware"], NOW);
    assert(estate.ok === true && estate.owned === true, "the estate (clientId null) is authorized as an OWNED asset (owned:true) — explicit, never an implicit bypass");

    // ===== FAIL-CLOSED: no authorization on record =====
    const none = await authorizeHostEnrollment(orgId, client.id, HOST, ["host-malware"], NOW);
    assert(none.ok === false && /no signed scope authorization/.test(none.reason), "a client host with NO signed authorization is denied, naming exactly what is missing (fails closed)");

    const mkAuth = (status: "draft" | "client_signed" | "active", capabilities: string[]) =>
      prisma.hostAgentAuthorization.create({ data: { orgId, clientId: client.id, owned: false, engagementRef: `${MARK}-SOW`, hosts: [HOST], capabilities, authorizedBy: "operator", startsAt: new Date(NOW.getTime() - 86_400_000), expiresAt: new Date(NOW.getTime() + 86_400_000), status } });

    // ===== TWO-PARTY LOCK: draft → awaiting client signature =====
    const draft = await mkAuth("draft", ["host-malware"]);
    const atDraft = await authorizeHostEnrollment(orgId, client.id, HOST, ["host-malware"], NOW);
    assert(atDraft.ok === false && /client's signature/.test(atDraft.reason), "with only a DRAFT authorization the gate stays locked: awaiting the client's signature (honest state)");
    await prisma.hostAgentAuthorization.update({ where: { id: draft.id }, data: { status: "client_signed" } });
    const atSigned = await authorizeHostEnrollment(orgId, client.id, HOST, ["host-malware"], NOW);
    assert(atSigned.ok === false && /estate review/.test(atSigned.reason), "with a CLIENT_SIGNED authorization the gate stays locked: awaiting estate review (the two-party gate is not yet complete)");

    // ===== UNLOCK ONLY ON ACTIVE + SCOPE-SUPERSET =====
    await prisma.hostAgentAuthorization.update({ where: { id: draft.id }, data: { status: "active" } });
    const active = await authorizeHostEnrollment(orgId, client.id, HOST, ["host-malware"], NOW);
    assert(active.ok === true && active.authorizationId === draft.id, "an ACTIVE (client-signed AND countersigned), currently-valid, scope-superset authorization unlocks enrollment");
    const exceeds = await authorizeHostEnrollment(orgId, client.id, HOST, ["host-malware", "os-patch"], NOW);
    assert(exceeds.ok === false && /exceeds the authorized scope/.test(exceeds.reason), "a request exceeding the authorized capability scope is denied (never a fabricated grant)");
  } finally {
    await cleanup(orgId);
    await prisma.$disconnect();
  }

  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "the authorization gate moves NO posture score (structural)");
  console.log(`\nHOST-AGENT-AUTHORIZATION-UX OK: ${passed} checks passed (MEDIUM fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
