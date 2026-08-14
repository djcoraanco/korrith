/*
 * Client-login Stage 1 -- the ADVERSARIAL scope-boundary suite. The question is NOT "does scope filtering
 * work when used correctly" but "can an authenticated CLIENT reach data that is not theirs by MISUSING
 * scope." Each case forces the attack and asserts the guard bites. A client principal is pinned to its own
 * clientId FROM THE SESSION; the cookie is an operator-only affordance; the estate/owner exemption is
 * structurally unreachable by a client.
 *
 * Red-test rule absolute: a red here means fix the CODE, never weaken the assertion.
 * Harness: `npx tsx test/client-authz.test.mts`.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { prisma } from "@/lib/prisma";
import { getActiveScope, type ScopePrincipal } from "@/lib/profile";
import { currentSubject, resolveJourneyGate, currentUpgradeAffordance } from "@/lib/entitlement-context";
import { canReviewJourney } from "@/lib/entitlements";
import { isClientPrincipal, type Tenant } from "@/lib/tenant";
import type { ActiveScope } from "@/lib/profile";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const src = (p: string) => readFileSync(join(process.cwd(), p), "utf8");

const MARK = "authz-s1-test";
// A getScope that THROWS: used to PROVE the client short-circuit returns BEFORE getScope is consulted (the
// same lock the owner exemption uses). If the principal-typed guard is absent, currentSubject falls through
// to getScope and this throw fails the test -- so the guard genuinely bites.
const boomScope = async (): Promise<ActiveScope> => { throw new Error("getScope must NOT be reached for a client principal"); };

function opTenant(orgId: string): Tenant {
  return { userId: `${MARK}-op`, orgId, orgName: "T", role: "owner", email: "op@t", name: null, clientId: null };
}
function clientTenant(orgId: string, clientId: string): Tenant {
  return { userId: `${MARK}-cu`, orgId, orgName: "T", role: "client", email: "cu@t", name: null, clientId };
}

async function main() {
  // Seed one org with TWO sibling clients under it (A = the caller, B = the victim).
  const org = await prisma.org.create({ data: { name: `${MARK}-org`, type: "operator" } });
  const A = await prisma.client.create({ data: { orgId: org.id, name: `${MARK}-A`, plan: "professional", subscriptionStatus: "active", subscriptionActivatedAt: new Date() } });
  const B = await prisma.client.create({ data: { orgId: org.id, name: `${MARK}-B` } });

  try {
    // ===== 1. SIBLING READ via cookie: a client is pinned to its OWN clientId; the cookie is IGNORED =====
    // getActiveScope for a client principal takes the client branch, which returns BEFORE cookies() is read.
    // (In this harness there is no request context, so if the client branch did NOT short-circuit and instead
    // fell through to cookies(), this call would THROW -- proving the cookie path is not reached for a client.)
    const scopeA = await getActiveScope({ orgId: org.id, clientId: A.id } as ScopePrincipal);
    assert(scopeA.kind === "client" && scopeA.clientId === A.id, "1a: a client principal (clientId=A) resolves to client A's scope");
    assert(scopeA.kind === "client" && scopeA.clientId !== B.id, "1b: it is NEVER sibling client B (the cookie cannot select another client)");
    // Even asking for A while a hostile cookie 'names' B changes nothing: the client branch never reads the cookie.
    const inv = src("src/lib/profile.ts");
    const clientBranch = inv.slice(inv.indexOf("export async function getActiveScope"), inv.indexOf("const selected = (await cookies())", inv.indexOf("export async function getActiveScope")));
    assert(/if \(principal\.clientId\)/.test(clientBranch) && /return/.test(clientBranch) && !/cookies\(\)/.test(clientBranch), "1c: STRUCTURAL -- the getActiveScope client branch returns BEFORE any cookies() read (the cookie is operator-only)");

    // ===== 2. ESTATE ESCALATION via cookie: a client can NEVER resolve to the estate =====
    assert(scopeA.kind !== ("estate" as string), "2a: a client principal never resolves to kind='estate'");
    // A client whose own row is (defensively) missing gets an EMPTY OWN scope -- never estate, never a sibling.
    const scopeMissing = await getActiveScope({ orgId: org.id, clientId: `${MARK}-ghost` } as ScopePrincipal);
    assert(scopeMissing.kind === "client", "2b: even a missing/cross-org client row yields kind='client' (empty own scope), NEVER estate");

    // ===== 3/6. THE EXEMPTION IS PRINCIPAL-TYPED: a client can never produce owner-ungated/estate =====
    // Inject a CLIENT tenant + a THROWING getScope. If the client short-circuit is absent, currentSubject
    // falls through to getScope and throws -> this line fails. With the guard it returns a plan-subject.
    const subj = await currentSubject({ getTenant: async () => clientTenant(org.id, A.id), getScope: boomScope });
    assert(subj.kind !== "owner-ungated", "3a: a CLIENT principal NEVER yields the owner-ungated subject (checked before owner/estate, without consulting getScope)");
    assert(subj.kind === "plan", "3b: a client principal is always a plan-gated subject");
    assert(canReviewJourney(subj) === false, "6a: canReviewJourney is FALSE for a client (only the ungated owner/estate may review)");
    // The journey gate evaluates a client on its OWN subscription (active here) -> fires; never owner-ungated.
    const gate = await resolveJourneyGate({ getTenant: async () => clientTenant(org.id, A.id), getScope: boomScope });
    assert(gate.fire === true && gate.fire && gate.clientId === A.id, "3c: the journey gate fires for the client on its OWN active subscription (from the session, not the cookie)");
    const up = await currentUpgradeAffordance({ getTenant: async () => clientTenant(org.id, A.id), getScope: boomScope });
    assert(up.show === true, "3d: the Upgrade affordance shows for a client (its own plan), reached without getScope");
    // STRUCTURAL: the client (clientId) check precedes the owner-role check in all three resolvers.
    const ec = src("src/lib/entitlement-context.ts");
    for (const fn of ["currentSubject", "resolveJourneyGate", "currentUpgradeAffordance"]) {
      const body = ec.slice(ec.indexOf(`export async function ${fn}`), ec.indexOf("\n}", ec.indexOf(`export async function ${fn}`)));
      assert(body.indexOf("if (t.clientId)") >= 0 && body.indexOf("if (t.clientId)") < body.indexOf('role === "owner"'), `6b: ${fn} checks the CLIENT principal BEFORE the owner exemption (structural, not a check after a forgeable value)`);
    }

    // ===== 4/5. ACTION BINDING: a client principal is DENIED operator actions =====
    assert(isClientPrincipal(clientTenant(org.id, A.id)) === true, "4a: isClientPrincipal is TRUE for a client tenant");
    assert(isClientPrincipal(opTenant(org.id)) === false, "5a: isClientPrincipal is FALSE for an operator (owner|admin|member, clientId null)");
    // The DENIED-outright actions (sweep / Layer-3 / agent enrollment / takedown) gate on requireOperator or
    // isClientPrincipal. A client hitting them is refused, not "own scope only".
    assert(/isClientPrincipal\(tenant\)/.test(src("src/app/api/clients/sweep/route.ts")) && /403/.test(src("src/app/api/clients/sweep/route.ts")), "4b: the sweep route DENIES a client principal with 403 (outbound/cost, fully denied)");
    for (const f of [
      "src/app/(dashboard)/active-testing/actions.ts",
      "src/app/(dashboard)/host-agents/actions.ts",
      "src/app/(dashboard)/adversary-view/actions.ts",
      "src/app/(dashboard)/websites/actions.ts",
      "src/app/(dashboard)/clients/actions.ts",
      "src/app/(dashboard)/assets/actions.ts",
      "src/app/(dashboard)/trust-center/actions.ts",
      "src/app/(dashboard)/cybersecurity/actions.ts",
      "src/app/(dashboard)/profile-actions.ts",
    ]) {
      assert(/requireOperator\(\)/.test(src(f)) && !/requireTenant\(\)/.test(src(f)), `4c: every clientId-accepting action uses requireOperator (client denied): ${f}`);
    }

    // ===== 5b. OPERATOR UNREGRESSED: the operator branch is still cookie-driven (unchanged affordance) =====
    assert(/const selected = \(await cookies\(\)\)\.get\(PROFILE_COOKIE\)/.test(inv), "5b: the OPERATOR branch of getActiveScope still reads the cookie (estate default / cookie-named client) -- operators unregressed");
    // resolveProfile shows only the client's own profile (no estate, no siblings) -- no sibling-name leak.
    assert(/if \(principal\.clientId\)/.test(src("src/lib/profile.ts").slice(src("src/lib/profile.ts").indexOf("export async function resolveProfile"))), "5c: resolveProfile is principal-typed (a client sees only its own profile, no estate/sibling)");

    // ===== S2. OPERATOR-PAGE URL LOCKDOWN: every operator-only page denies a client principal =====
    // requireOperator redirects a client principal (clientId != null) -> a client cannot reach these by URL.
    // Structural completeness lock: a page left on bare requireTenant (a missed lock) fails this test.
    const OPERATOR_ONLY = [
      "src/app/(dashboard)/clients/page.tsx", "src/app/(dashboard)/clients/[id]/page.tsx",
      "src/app/(dashboard)/settings/page.tsx", "src/app/(dashboard)/version-log/page.tsx",
      "src/app/(dashboard)/approvals/page.tsx", "src/app/(dashboard)/diag/page.tsx",
      "src/app/(dashboard)/websites/page.tsx", "src/app/(dashboard)/websites/[id]/page.tsx",
      "src/app/(dashboard)/host-agents/page.tsx", "src/app/(dashboard)/active-testing/page.tsx",
      "src/app/(dashboard)/automation/page.tsx", "src/app/(dashboard)/agents/page.tsx",
      "src/app/(dashboard)/argus/page.tsx", "src/app/(dashboard)/adversary-view/page.tsx",
      "src/app/(dashboard)/fleet/page.tsx", "src/app/(dashboard)/detections/page.tsx",
      "src/app/(dashboard)/assurance/page.tsx", "src/app/(dashboard)/trust-center/page.tsx",
      "src/app/(dashboard)/attestations/page.tsx", "src/app/(dashboard)/startup-guide/page.tsx",
      "src/app/api/host-agents/authorization/[id]/agreement/route.ts",
      "src/app/api/active-testing/authorization/[id]/agreement/route.ts",
    ];
    for (const f of OPERATOR_ONLY) {
      const body = src(f);
      assert(/requireOperator\(\)/.test(body) && !/requireTenant\(\)/.test(body), `S2a: operator-only page is LOCKED to requireOperator (client denied): ${f}`);
    }

    // ===== S2. CLIENT-VIEWABLE pages are NOT over-locked -- they stay requireTenant (S1 pins own scope) =====
    const CLIENT_VIEWABLE = [
      "src/app/(dashboard)/dashboard/page.tsx", "src/app/(dashboard)/cybersecurity/page.tsx",
      "src/app/(dashboard)/cybersecurity/domains/page.tsx", "src/app/(dashboard)/cybersecurity/history/page.tsx",
      "src/app/(dashboard)/cybersecurity/resolved/page.tsx", "src/app/(dashboard)/cybersecurity/finding/[id]/page.tsx",
      "src/app/(dashboard)/journey/page.tsx", "src/app/(dashboard)/upgrade/page.tsx",
      "src/app/(dashboard)/instructions/page.tsx", "src/app/(dashboard)/quantum/page.tsx",
      "src/app/(dashboard)/recommendations/page.tsx", "src/app/(dashboard)/news/page.tsx",
      "src/app/(dashboard)/cybersecurity/report/pdf/route.ts", "src/app/(dashboard)/cybersecurity/report/one-pager/route.ts",
    ];
    for (const f of CLIENT_VIEWABLE) {
      const body = src(f);
      assert(/requireTenant\(\)/.test(body) && !/requireOperator\(\)/.test(body), `S2b: client-viewable own-scope page stays requireTenant (not over-locked): ${f}`);
    }

    // ===== S2. finding/[id] SCOPE-BIND: the unscoped [id] is bound to the client's own scope =====
    // loadFindingDetail reads by (orgId,id); for a CLIENT principal the finding must be in its OWN scope
    // (insightsForClient -- the boundary client-isolation.test.mts locks behaviourally) or notFound. Keyed on
    // the PRINCIPAL (tenant.clientId), so an operator viewing a client scope is UNAFFECTED (no regression).
    const fd = src("src/app/(dashboard)/cybersecurity/finding/[id]/page.tsx");
    assert(/if \(tenant\.clientId\)/.test(fd) && /insightsForClient\(/.test(fd) && /notFound\(\)/.test(fd), "S2c: finding/[id] binds its [id] to the client's own scope (a client cannot open a sibling/estate finding by URL); operator unaffected");

    console.log(`\nCLIENT-AUTHZ (S1+S2) OK: ${passed} checks passed`);
  } finally {
    await prisma.client.deleteMany({ where: { orgId: org.id } });
    await prisma.org.delete({ where: { id: org.id } });
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
