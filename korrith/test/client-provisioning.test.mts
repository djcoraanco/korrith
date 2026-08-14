/*
 * Client-login Stage 3a -- PROVISIONING. The no-duplicate-identity invariant is the point: an operator
 * invites a user against an EXISTING Client; consuming mints a role='client' User bound to that same
 * clientId; a client NEVER self-provisions and NO Client/Org is ever created. Each case forces the attack.
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness: `npx tsx test/client-provisioning.test.mts`.
 */
import { readFileSync } from "node:fs";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";

import { prisma } from "@/lib/prisma";
import { issueClientUserInvite, consumeClientUserInvite, CLIENT_INVITE_TTL_MS } from "@/lib/client-provisioning";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const src = (p: string) => readFileSync(join(process.cwd(), p), "utf8");

const MARK = "provs3a-test";
const RUN = randomBytes(4).toString("hex");
const mail = (s: string) => `${MARK}-${RUN}-${s}@t.example`;

async function main() {
  // Two orgs: O1 (the operator) with clients A + B, and O2 (a DIFFERENT org) with client C -- the cross-org
  // target that must be rejected.
  const o1 = await prisma.org.create({ data: { name: `${MARK}-o1`, type: "operator" } });
  const o2 = await prisma.org.create({ data: { name: `${MARK}-o2`, type: "operator" } });
  const A = await prisma.client.create({ data: { orgId: o1.id, name: `${MARK}-A` } });
  const B = await prisma.client.create({ data: { orgId: o1.id, name: `${MARK}-B` } });
  const C = await prisma.client.create({ data: { orgId: o2.id, name: `${MARK}-C` } });

  try {
    // ===== 1. INVITE BINDS ONLY TO AN EXISTING CLIENT IN THE OPERATOR'S ORG =====
    const good = await issueClientUserInvite(o1.id, { clientId: A.id, email: mail("a"), createdBy: "op" });
    assert(good.ok === true, "1a: an invite to an EXISTING client in the operator's org is issued");
    const nonexistent = await issueClientUserInvite(o1.id, { clientId: `${MARK}-ghost`, email: mail("x"), createdBy: "op" });
    assert(nonexistent.ok === false, "1b: an invite to a NON-EXISTENT clientId is REJECTED (never creates a client)");
    // CROSS-ORG: C belongs to O2. Issuing under O1 must NOT find it (the orgId scoping is the guard).
    const crossOrg = await issueClientUserInvite(o1.id, { clientId: C.id, email: mail("x2"), createdBy: "op" });
    assert(crossOrg.ok === false, "1c: an invite to a SIBLING ORG's client is REJECTED (cross-org boundary)");

    // ===== 2. CONSUME creates User{role:'client', clientId} and NO Client/Org is created =====
    const clientsBefore = await prisma.client.count();
    const orgsBefore = await prisma.org.count();
    const token = good.ok ? good.token : "";
    const consumed = await consumeClientUserInvite(token, "a-strong-password");
    assert(consumed.ok === true && consumed.ok && consumed.clientId === A.id, "2a: consume creates a user bound to the invite's clientId (A)");
    const u = consumed.ok ? await prisma.user.findUnique({ where: { id: consumed.userId }, select: { role: true, clientId: true, orgId: true, passwordHash: true } }) : null;
    assert(u?.role === "client" && u?.clientId === A.id && u?.orgId === o1.id && !!u?.passwordHash, "2b: the user is role='client', clientId=A, orgId=the operator org, with a password hash");
    assert((await prisma.client.count()) === clientsBefore && (await prisma.org.count()) === orgsBefore, "2c: BEHAVIORAL -- Client and Org counts are UNCHANGED by consume (no client.create / org.create)");

    // ===== 2d. ALLOWLIST grep-lock: the ONLY prisma .create calls in the module are clientUserInvite + user =====
    const mod = src("src/lib/client-provisioning.ts");
    const creates = [...mod.matchAll(/prisma\.(\w+)\.create\(/g)].map((m) => m[1]);
    const createSet = [...new Set(creates)].sort();
    assert(JSON.stringify(createSet) === JSON.stringify(["clientUserInvite", "user"]), `2d: ALLOWLIST -- the module's only prisma.*.create calls are clientUserInvite + user (found: ${createSet.join(", ")}) -- no client.create/org.create/asset.create can exist`);
    assert(!/prisma\.client\.create\(/.test(mod) && !/prisma\.org\.create\(/.test(mod), "2e: explicitly NO prisma.client.create / prisma.org.create in the provisioning module");

    // ===== 3. SECOND USER for the SAME client = a second invite to the same clientId, shared clientId =====
    const inv2 = await issueClientUserInvite(o1.id, { clientId: A.id, email: mail("a2"), createdBy: "op" });
    const cons2 = inv2.ok ? await consumeClientUserInvite(inv2.token, "another-strong-pw") : { ok: false as const, reason: "no token" };
    assert(cons2.ok === true && cons2.ok && cons2.clientId === A.id, "3a: a SECOND invite to the same client yields a second user SHARING that clientId");
    const aUsers = await prisma.user.count({ where: { clientId: A.id } });
    assert(aUsers === 2, "3b: client A now has TWO client users, same clientId, no Client created");

    // ===== 4. EXPIRED / USED / UNKNOWN token rejected =====
    const unknown = await consumeClientUserInvite(`kinv_${randomBytes(24).toString("hex")}`, "whatever-pw-8");
    assert(unknown.ok === false, "4a: an UNKNOWN token is rejected");
    // already-used: the first invite's token was consumed in step 2 -> a second consume fails.
    const reuse = await consumeClientUserInvite(token, "whatever-pw-8");
    assert(reuse.ok === false, "4b: an ALREADY-USED token is rejected (single-use)");
    // expired: issue then force the stored expiresAt into the past, then consume.
    const inv3 = await issueClientUserInvite(o1.id, { clientId: B.id, email: mail("b"), createdBy: "op" });
    if (inv3.ok) await prisma.clientUserInvite.update({ where: { id: inv3.inviteId }, data: { expiresAt: new Date(Date.now() - 1000) } });
    const expired = inv3.ok ? await consumeClientUserInvite(inv3.token, "whatever-pw-8") : { ok: true as const, userId: "", clientId: "" };
    assert(expired.ok === false, "4c: an EXPIRED token is rejected");
    assert(CLIENT_INVITE_TTL_MS === 7 * 24 * 60 * 60 * 1000, "4d: the invite TTL is 7 days");

    // ===== 5. ATOMIC SINGLE-USE: a concurrent double-consume -> EXACTLY ONE wins, ONE user created =====
    const raceInv = await issueClientUserInvite(o1.id, { clientId: B.id, email: mail("race"), createdBy: "op" });
    const rToken = raceInv.ok ? raceInv.token : "";
    const [r1, r2] = await Promise.all([
      consumeClientUserInvite(rToken, "race-password-1"),
      consumeClientUserInvite(rToken, "race-password-2"),
    ]);
    const wins = [r1, r2].filter((r) => r.ok).length;
    assert(wins === 1, "5a: a concurrent double-consume -> EXACTLY ONE succeeds (the atomic usedAt:null claim serializes them)");
    const raceUsers = await prisma.user.count({ where: { clientId: B.id, email: mail("race") } });
    assert(raceUsers === 1, "5b: exactly ONE user is created from the raced invite (no duplicate principal)");

    // ===== 6. OPERATOR-ONLY issuance + NO LOGIN PATH exists in S3a =====
    const actions = src("src/app/(dashboard)/clients/actions.ts");
    assert(/export async function inviteClientUserAction/.test(actions) && /requireOperator\(\)/.test(actions) && !/requireTenant\(\)/.test(actions), "6a: the invite-issue action is operator-only (requireOperator; a client principal is denied)");
    // Match an actual signIn CALL (signIn(...)), not the word in prose -- the module's comments say "there is
    // no signIn", which is the point; the guarantee is that no signIn is INVOKED.
    assert(!/signIn\s*\(/.test(mod) && !/signIn\s*\(/.test(actions), "6b: NO LOGIN -- neither the provisioning module nor the issue action INVOKES signIn (no session issued; login is S3c)");
    // S3c has since built the PUBLIC set-password page + setPasswordAction (consume-then-signIn). S3a's
    // ENDURING boundary is that the PROVISIONING MODULE stays login-free: consume mints the user row only,
    // and all login wiring (signIn) lives OUTSIDE it in the app action layer. So the page now exists (S3c),
    // and the module itself still invokes no signIn (6b locks the module + issue action; this locks the
    // module-vs-page separation stays even now that the page is built).
    assert(existsSync(join(process.cwd(), "src/app/set-password")) && !/signIn\s*\(/.test(mod), "6c: S3c built the public set-password page; the provisioning module itself still mints the user only (no signIn -- the login wiring lives in the app action layer)");

    console.log(`\nCLIENT-PROVISIONING (S3a) OK: ${passed} checks passed`);
  } finally {
    await prisma.user.deleteMany({ where: { email: { startsWith: MARK } } });
    await prisma.clientUserInvite.deleteMany({ where: { orgId: { in: [o1.id, o2.id] } } });
    await prisma.client.deleteMany({ where: { orgId: { in: [o1.id, o2.id] } } });
    await prisma.org.deleteMany({ where: { id: { in: [o1.id, o2.id] } } });
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
