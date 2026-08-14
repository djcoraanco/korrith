/*
 * Client-login S3c -- the login switch (mechanism only; the adversarial boundary suite is S3d). Proves:
 *   - the authorize() factoring is behavior-preserving (an operator's verifyPassword result is byte-identical
 *     to the pre-S3c object; the second-factor seam is always-true now but IS the gate);
 *   - the happy path: a valid invite -> set-password (consume) mints a role='client' user whose credentials
 *     then authenticate through the SAME verifyPassword the client will use forever;
 *   - fail-closed: an invalid / expired / used token creates NO user and mints NO session;
 *   - no-enumeration: verifyPassword returns null indistinguishably for wrong-password vs no-user;
 *   - the /set-password page is public in the auth allowlist (an un-authenticated invitee reaches it).
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness (DB-backed): `npx tsx test/client-login-s3c.test.mts` with .env.test loaded.
 */
import { readFileSync } from "node:fs";
import bcrypt from "bcryptjs";

import { verifyPassword, secondFactorSatisfied, credentialMethod, authenticateCredential } from "@/lib/auth-credentials";
import { issueClientUserInvite, consumeClientUserInvite } from "@/lib/client-provisioning";
import { authConfig } from "@/auth.config";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const MARK = "s3c-login-switch";
const OP_EMAIL = `${MARK}-operator@example.test`;
const CL_EMAIL = `${MARK}-client@example.test`;
const PW = "Correct-Horse-8";

async function removeFixtures(orgId: string) {
  await prisma.clientUserInvite.deleteMany({ where: { orgId, email: { in: [CL_EMAIL, `${MARK}-x@example.test`] } } });
  const users = await prisma.user.findMany({ where: { orgId, email: { startsWith: MARK } }, select: { id: true } });
  const ids = users.map((u) => u.id);
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "user", entityId: { in: ids } } });
  await prisma.clientUserInvite.deleteMany({ where: { orgId, usedByUserId: { in: ids } } });
  await prisma.user.deleteMany({ where: { orgId, email: { startsWith: MARK } } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true, name: true } });
  if (!org) fail("no org in the test DB (seed required)");
  const orgId = org!.id;
  const client = await prisma.client.findFirst({ where: { orgId }, select: { id: true } });
  if (!client) fail("no client in the test DB (seed required)");
  const clientId = client!.id;
  await removeFixtures(orgId);

  try {
    // ===== 1. OPERATOR login BYTE-IDENTICAL through the factored verifyPassword =====
    const operator = await prisma.user.create({ data: { email: OP_EMAIL, name: "S3c Operator", role: "member", orgId, passwordHash: await bcrypt.hash(PW, 12) }, select: { id: true, tokenVersion: true } });
    const opUser = await verifyPassword({ email: OP_EMAIL, password: PW });
    assert(opUser != null, "1: verifyPassword admits the operator with the correct password");
    // The exact object the pre-S3c authorize() returned for an operator (clientId null).
    assert(JSON.stringify(opUser) === JSON.stringify({ id: operator.id, email: OP_EMAIL, name: "S3c Operator", orgId, orgName: org!.name, role: "member", clientId: null, tokenVersion: operator.tokenVersion }), "1b: the operator session object is byte-identical to the pre-S3c authorize() result (clientId null)");
    assert((await verifyPassword({ email: OP_EMAIL, password: "wrong-password" })) === null, "1c: a wrong password -> null");
    assert((await verifyPassword({ email: "nobody@example.test", password: PW })) === null, "1d: an unknown email -> null");
    assert((await verifyPassword({ email: "not-an-email", password: PW })) === null, "1e: a malformed input -> null (zod parse)");

    // ===== 2. the SECOND-FACTOR seam: always true now, but authorize GATES on it =====
    assert(secondFactorSatisfied(opUser!) === true && secondFactorSatisfied(opUser!, "000000") === true, "2: secondFactorSatisfied is always true today (no MFA yet)");
    const authSrc = readFileSync(new URL("../src/auth.ts", import.meta.url), "utf8");
    assert(/authenticateCredential\(raw\)/.test(authSrc) && /if \(!secondFactorSatisfied\(user/.test(authSrc), "2b: authorize() dispatches via authenticateCredential (auth-method seam) then gates on secondFactorSatisfied (MFA seam) -- a future false/branch inserts without a rewrite");

    // ===== 3. HAPPY PATH: invite -> consume mints a client user; those credentials authenticate =====
    const issued = await issueClientUserInvite(orgId, { clientId, email: CL_EMAIL });
    assert(issued.ok, "3: an operator issues a set-password invite for an existing client");
    const beforeCount = await prisma.user.count({ where: { orgId, email: CL_EMAIL } });
    const consumed = await consumeClientUserInvite((issued as { token: string }).token, PW);
    assert(consumed.ok, "3b: consuming the invite with a password succeeds");
    assert(consumed.ok && consumed.email === CL_EMAIL && consumed.clientId === clientId, "3c: the ok result carries email (S3c) + the real clientId, for the set-password signIn");
    const clientUser = await prisma.user.findUnique({ where: { email: CL_EMAIL }, select: { role: true, clientId: true } });
    assert(beforeCount === 0 && clientUser?.role === "client" && clientUser?.clientId === clientId, "3d: exactly one role='client' user was created, bound to the invite's existing clientId");
    // The set-password credentials authenticate through the SAME verifyPassword the client uses forever.
    const clUser = await verifyPassword({ email: CL_EMAIL, password: PW });
    assert(clUser != null && clUser.clientId === clientId && clUser.role === "client", "3e: the new client's credentials authenticate and carry the real clientId (the session S1/S2/S3b then constrain)");

    // ===== 4. FAIL-CLOSED: invalid / used / expired token -> NO user, NO session =====
    const cUsersBefore = await prisma.user.count({ where: { orgId, role: "client", email: { startsWith: MARK } } });
    assert(!(await consumeClientUserInvite("kinv_deadbeefdeadbeef", PW)).ok, "4: an unrecognized token fails closed");
    assert(!(await consumeClientUserInvite((issued as { token: string }).token, PW)).ok, "4b: the already-used token fails closed (single-use)");
    const expired = await issueClientUserInvite(orgId, { clientId, email: `${MARK}-x@example.test` });
    const expiredRes = await consumeClientUserInvite((expired as { token: string }).token, PW, { now: new Date(Date.now() + 8 * 24 * 60 * 60 * 1000) });
    assert(!expiredRes.ok, "4c: an expired token fails closed");
    const cUsersAfter = await prisma.user.count({ where: { orgId, role: "client", email: { startsWith: MARK } } });
    assert(cUsersBefore === cUsersAfter, "4d: NO client user was created by any failed consume (fail-closed: no user, no session)");

    // ===== 5. NO ENUMERATION: verifyPassword returns null INDISTINGUISHABLY for wrong-pw vs no-user =====
    const noUser = await verifyPassword({ email: "ghost@example.test", password: PW });
    const wrongPw = await verifyPassword({ email: OP_EMAIL, password: "nope" });
    assert(noUser === null && wrongPw === null, "5: unknown-email and wrong-password both -> null (the caller cannot distinguish them)");
    const actionsSrc = readFileSync(new URL("../src/lib/actions.ts", import.meta.url), "utf8");
    assert(/return "Invalid email or password\."/.test(actionsSrc), "5b: the login action returns a single generic message (no enumeration of which was wrong)");

    // ===== 6. the /set-password page is PUBLIC in the auth allowlist (un-authenticated invitee reaches it) =====
    const authorized = authConfig.callbacks!.authorized!;
    const at = (path: string, loggedIn: boolean) => authorized({ auth: (loggedIn ? { user: { id: "x" } } : null) as never, request: { nextUrl: new URL(`http://localhost${path}`) } as never } as never);
    assert(at("/set-password?token=kinv_abc", false) === true, "6: an UN-authenticated request to /set-password is allowed (public by design)");
    assert(at("/dashboard", false) === false, "6b: an un-authenticated request to a normal page is NOT allowed (allowlist is specific, not a hole)");

    // ===== 7. THE TWO INERT SEAMS -- real insertion points, no change to password behavior =====
    // (a) AUTH-METHOD seam: only "password" is implemented; authenticateCredential is byte-identical to
    //     verifyPassword for a password login (both operator and client).
    assert(credentialMethod({ email: OP_EMAIL, password: PW }) === "password", "7: credentialMethod classifies today's login as 'password' (the only implemented method)");
    const viaDispatch = await authenticateCredential({ email: OP_EMAIL, password: PW });
    assert(JSON.stringify(viaDispatch) === JSON.stringify(opUser), "7b: AUTH-METHOD seam -- authenticateCredential('password') is byte-identical to verifyPassword (no behavior change)");
    const clViaDispatch = await authenticateCredential({ email: CL_EMAIL, password: PW });
    assert(clViaDispatch != null && clViaDispatch.clientId === clientId, "7c: the client also authenticates through the dispatch identically (same password branch)");
    assert((await authenticateCredential({ email: OP_EMAIL, password: "wrong" })) === null, "7d: the dispatch fails closed on a bad password (same as verifyPassword)");
    // (b) SECOND-FACTOR seam: always true now, but authorize gates on it (a future false would block login).
    assert(secondFactorSatisfied(opUser!) === true, "7e: SECOND-FACTOR seam is always true today (no MFA)");
    // (c) EXTERNAL-IDENTITY field: a password user (operator AND client) carries externalId NULL -- the field
    //     is reserved for a future opaque IdP subject, written by NOTHING in S3c.
    const opRow = await prisma.user.findUnique({ where: { email: OP_EMAIL }, select: { externalId: true } });
    const clRow = await prisma.user.findUnique({ where: { email: CL_EMAIL }, select: { externalId: true } });
    assert(opRow?.externalId === null && clRow?.externalId === null, "7f: EXTERNAL-IDENTITY seam -- a password operator and a password client both have externalId NULL (reserved, inert)");
    // (d) HARD LINE: no code writes externalId anywhere in S3c, and it is documented opaque-IdP-only.
    const credSrc = readFileSync(new URL("../src/lib/auth-credentials.ts", import.meta.url), "utf8");
    const provSrc = readFileSync(new URL("../src/lib/client-provisioning.ts", import.meta.url), "utf8");
    const actSrc = readFileSync(new URL("../src/lib/actions.ts", import.meta.url), "utf8");
    assert(!/externalId\s*[:=]/.test(credSrc) && !/externalId\s*[:=]/.test(provSrc) && !/externalId\s*[:=]/.test(actSrc), "7g: NO code path in S3c writes externalId (the reserve is inert -- no auth/provisioning/action assigns it)");
    const schemaSrc = readFileSync(new URL("../prisma/schema.prisma", import.meta.url), "utf8");
    assert(/opaque IdP-subject reference/.test(schemaSrc) && /NEVER a raw government ID/.test(schemaSrc), "7h: externalId is documented opaque-IdP-subject-only, NEVER a government ID number (the hard line)");

    console.log(`\nCLIENT-LOGIN S3C OK: ${passed} checks passed`);
  } finally {
    await removeFixtures(orgId);
    await prisma.$disconnect();
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
