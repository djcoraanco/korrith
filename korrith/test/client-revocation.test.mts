/*
 * Client-login Stage 3b -- REVOCATION. A stateless JWT can't be revoked by deleting the row; the per-request
 * check in requireTenant/getTenant IS the mechanism. Each case forces the attack: a revoked/disabled/rotated
 * user's LIVE session must be rejected on the NEXT resolve; a normal session must NOT be falsely rejected; an
 * OLD session (no tokenVersion claim) must survive the deploy against a user still at version 0.
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness: `npx tsx test/client-revocation.test.mts`.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";

import { prisma } from "@/lib/prisma";
import { sessionRevoked } from "@/lib/tenant";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const src = (p: string) => readFileSync(join(process.cwd(), p), "utf8");

const MARK = "revs3b-test";
const RUN = randomBytes(4).toString("hex");
// The exact select requireTenant/getTenant use, so the behavioral test exercises the real row shape.
const fetchRow = (id: string) => prisma.user.findUnique({ where: { id }, select: { disabledAt: true, tokenVersion: true } });

async function main() {
  const org = await prisma.org.create({ data: { name: `${MARK}-org`, type: "operator" } });
  // A member OPERATOR (clientId null). Revocation applies identically to a client user (same User table); the
  // row states below are what the check reads regardless of principal type.
  const user = await prisma.user.create({ data: { email: `${MARK}-${RUN}@t.example`, role: "member", orgId: org.id, passwordHash: "x" }, select: { id: true, tokenVersion: true } });

  try {
    // ===== PURE VERDICT (sessionRevoked) -- the testable core, incl. old-session safety =====
    assert(sessionRevoked(0, null) === true, "P1: a MISSING user row (deleted) -> REJECT");
    assert(sessionRevoked(0, { disabledAt: new Date(), tokenVersion: 0 }) === true, "P2: disabledAt set -> REJECT");
    assert(sessionRevoked(0, { disabledAt: null, tokenVersion: 1 }) === true, "P3: session version 0 vs user version 1 (rotated) -> REJECT");
    assert(sessionRevoked(0, { disabledAt: null, tokenVersion: 0 }) === false, "P4: not disabled + matching version -> ALLOW (no false rejection)");
    // OLD-SESSION SAFETY: a session minted before S3b has no tokenVersion claim (undefined).
    assert(sessionRevoked(undefined, { disabledAt: null, tokenVersion: 0 }) === false, "P5: OLD session (undefined version) vs user at version 0 -> ALLOW (survives the deploy)");
    assert(sessionRevoked(undefined, { disabledAt: null, tokenVersion: 1 }) === true, "P6: OLD session (undefined -> 0) vs a BUMPED user (version 1) -> REJECT");

    // ===== BEHAVIORAL (real DB row, the exact select the check uses) =====
    assert(sessionRevoked(user.tokenVersion, await fetchRow(user.id)) === false, "B1: a LIVE session resolves (user not revoked, versions match)");
    // Disable -> next resolve rejects.
    await prisma.user.update({ where: { id: user.id }, data: { disabledAt: new Date() } });
    assert(sessionRevoked(user.tokenVersion, await fetchRow(user.id)) === true, "B2: after set disabledAt, the SAME live session is REJECTED on the next resolve");
    // Re-enable but BUMP the version -> the old session (version 0) is rejected by version mismatch.
    await prisma.user.update({ where: { id: user.id }, data: { disabledAt: null, tokenVersion: { increment: 1 } } });
    assert(sessionRevoked(0, await fetchRow(user.id)) === true, "B3: after bumping tokenVersion, the old-version session is REJECTED (forced re-login)");
    const bumped = await fetchRow(user.id);
    assert(sessionRevoked(bumped!.tokenVersion, bumped) === false, "B4: a NEW session at the bumped version resolves again (re-login works)");
    // Delete the row -> rejected as missing.
    await prisma.user.delete({ where: { id: user.id } });
    assert(sessionRevoked(0, await fetchRow(user.id)) === true, "B5: a DELETED user row -> REJECT (missing)");

    // ===== STRUCTURAL WIRING -- the check is in the choke point, tokenVersion threads through =====
    const tenant = src("src/lib/tenant.ts");
    for (const fn of ["requireTenant", "getTenant"]) {
      const body = tenant.slice(tenant.indexOf(`export async function ${fn}`), tenant.indexOf("\n}", tenant.indexOf(`export async function ${fn}`)));
      assert(/revocationRejects\(/.test(body), `W1: ${fn} calls revocationRejects (the per-request revocation check is wired into the choke point)`);
    }
    assert(/sessionTokenVersion \?\? 0/.test(tenant), "W2: the verdict treats a missing session version as 0 (old-session deploy safety)");
    assert(/findUnique\(\{ where: \{ id: userId \}/.test(tenant), "W3: the lookup is a single indexed findUnique on User.id (the PK)");
    // S3c factored the credentials logic into verifyPassword (src/lib/auth-credentials.ts); authorize() composes
    // the auth-method dispatch (authenticateCredential -> verifyPassword) and returns its result. The
    // tokenVersion return lives WITH the code (behavior unchanged); authorize returns the dispatched user.
    assert(/tokenVersion: user\.tokenVersion/.test(src("src/lib/auth-credentials.ts")) && /const user = await authenticateCredential\(raw\)/.test(src("src/auth.ts")) && /return user;/.test(src("src/auth.ts")), "W4: authorize() returns tokenVersion from the user row (built in verifyPassword, dispatched via authenticateCredential, returned by authorize)");
    assert(/token\.tokenVersion = user\.tokenVersion/.test(src("src/auth.config.ts")) && /session\.user\.tokenVersion = .*token\.tokenVersion/.test(src("src/auth.config.ts")), "W5: tokenVersion threads through the jwt + session callbacks (session coalesces a missing claim to 0)");
    assert(/tokenVersion\?: number/.test(src("src/types/next-auth.d.ts")), "W6: the session/JWT types carry tokenVersion");

    // ===== THE REVOKE ACTION is operator-only and org-scoped =====
    const actions = src("src/app/(dashboard)/clients/actions.ts");
    assert(/export async function revokeClientUserAction/.test(actions), "R1: a revoke action exists");
    const rev = actions.slice(actions.indexOf("export async function revokeClientUserAction"));
    assert(/requireOperator\(\)/.test(rev.slice(0, 200)), "R2: revoke is operator-only (requireOperator -- a client principal cannot revoke)");
    assert(/where: \{ id: userId, orgId: t\.orgId \}/.test(rev) && /disabledAt: new Date\(\)/.test(rev) && /tokenVersion: \{ increment: 1 \}/.test(rev), "R3: revoke sets disabledAt=now AND bumps tokenVersion, org-scoped (can only revoke a user in the operator's own org)");

    console.log(`\nCLIENT-REVOCATION (S3b) OK: ${passed} checks passed`);
  } finally {
    await prisma.user.deleteMany({ where: { email: { startsWith: MARK } } });
    await prisma.org.deleteMany({ where: { id: org.id } });
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
