/*
 * identity-access test (runs under tsx; uses the DB on a throwaway org, no network).
 *
 * Asserts the identity-access agent's discipline against real and injected data:
 *   - the estate store reads the auth store at ROLE and COUNT level only (no name or
 *     email is ever loaded), privileged separated from end-user accounts;
 *   - MFA posture is reported honestly and never implied to be on;
 *   - new-admin detection records a baseline on the first run and raises a finding
 *     only when a new privileged id appears against the stored baseline;
 *   - the FIM indicator is an honest unwired hook with no source, a real burst
 *     finding with one, never a clean bill from no source;
 *   - findings are estate security findings (entityType "platform", a client never
 *     sees them) and supersede on re-assessment;
 *   - PII minimization: no end-user name, email or other PII appears in any finding
 *     or in the recorded event payload.
 * Cleans up the throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import {
  estateIdentityStore,
  identityFindings,
  runIdentityAccess,
  identityAccessState,
  type IdentitySnapshot,
  IDENTITY_ACCESS_AGENT,
} from "@/lib/agents/identity-access";
import { isOperationalFinding } from "@/lib/cyber";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

const NAME_OWNER = "Zoltan Privileged-Owner";
const EMAIL_OWNER = "zoltan.owner@throwaway-ia.example";
const NAME_MEMBER = "Mallory End-User";
const EMAIL_MEMBER = "mallory.enduser@throwaway-ia.example";

async function main() {
  const org = await prisma.org.create({ data: { name: `IA Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;

  try {
    // Seed a real auth store: 1 owner + 1 admin (privileged), 2 members (end-users),
    // one of them just created (a 24h-new end user). Distinctive names/emails so the
    // PII assertions are meaningful.
    const owner = await prisma.user.create({ data: { orgId, email: EMAIL_OWNER, name: NAME_OWNER, role: "owner", passwordHash: "x" } });
    await prisma.user.create({ data: { orgId, email: `admin@throwaway-ia.example`, name: "Ada Admin", role: "admin", passwordHash: "x" } });
    await prisma.user.create({ data: { orgId, email: EMAIL_MEMBER, name: NAME_MEMBER, role: "member", passwordHash: "x" } });
    await prisma.user.create({ data: { orgId, email: `member2@throwaway-ia.example`, name: "Member Two", role: "member", passwordHash: "x" } });

    // 1) The estate store reads role + count only, never name or email.
    const snap = await estateIdentityStore(orgId)();
    check(snap.privilegedCount === 2, `privilegedCount should be 2 (owner+admin), got ${snap.privilegedCount}`);
    check(snap.privilegedRoles.some((r) => r.role === "owner" && r.count === 1) && snap.privilegedRoles.some((r) => r.role === "admin" && r.count === 1), `privileged roles should be 1 owner + 1 admin, got ${JSON.stringify(snap.privilegedRoles)}`);
    check(snap.endUserCount === 2, `endUserCount (members) should be 2, got ${snap.endUserCount}`);
    check(snap.endUserNew24h === 2, `endUserNew24h should be 2 (both just created), got ${snap.endUserNew24h}`);
    check(snap.mfaSupported === false && snap.mfaEnforcedForPrivileged === false, "MFA must be reported not-supported/not-enforced honestly, never assumed on");
    check(snap.fim === null, "no FIM source is wired, so fim must be null (an honest unwired hook)");
    const snapJson = JSON.stringify(snap);
    check(!snapJson.includes("@"), "the snapshot must contain no email address (no PII loaded)");
    check(!snapJson.includes(NAME_OWNER) && !snapJson.includes(NAME_MEMBER) && !/Ada Admin|Member Two/.test(snapJson), "the snapshot must contain no account name (no PII loaded)");

    // 2) First-run findings: MFA honest finding, FIM unwired hook, new-admin baseline.
    const first = identityFindings(snap, null);
    check(first.newAdmin.state === "baseline", `first run must record a baseline (no prior comparison), got ${first.newAdmin.state}`);
    check(first.findings.some((f) => /MFA not enforced/i.test(f.title)), "first run must raise the honest 'MFA not enforced' finding");
    check(first.fimState === "unwired" && first.findings.some((f) => /FIM|file-integrity/i.test(f.title)), "first run must raise the honest 'FIM source not wired' finding");
    check(!first.findings.some((f) => /new .*privileged|new admin/i.test(f.title)), "first run must NOT claim a new admin (no baseline existed)");

    // 3) New-admin detection: a prior baseline missing the current admin -> 1 new.
    const priorMinusAdmin = snap.privilegedIds.slice(0, 1); // pretend only one was known before
    const second = identityFindings(snap, priorMinusAdmin);
    check(second.newAdmin.state === "detected" && second.newAdmin.count === 1, `a new privileged id vs the baseline must be detected as 1 new admin, got ${JSON.stringify(second.newAdmin)}`);
    check(second.findings.some((f) => /new or newly elevated privileged/i.test(f.title) && f.severity === "high"), "a detected new admin must be a high-severity finding");

    // No-change baseline: prior equals current -> no new admin.
    const noChange = identityFindings(snap, snap.privilegedIds);
    check(noChange.newAdmin.state === "none", `an unchanged privileged set must read 'none', got ${noChange.newAdmin.state}`);

    // 4) MFA never implied on: when enforced, no MFA finding.
    const mfaOn: IdentitySnapshot = { ...snap, mfaSupported: true, mfaEnforcedForPrivileged: true };
    check(!identityFindings(mfaOn, snap.privilegedIds).findings.some((f) => /MFA not enforced/i.test(f.title)), "no MFA finding when MFA is genuinely enforced");

    // 4b) FIM burst is a real high finding; a small change count is clean.
    const fimBurst: IdentitySnapshot = { ...snap, fim: { source: "auditd", changes24h: 80 } };
    const burst = identityFindings(fimBurst, snap.privilegedIds);
    check(burst.fimState === "change-detected" && burst.findings.some((f) => /mass-change detected/i.test(f.title) && f.severity === "high"), "a FIM burst must be a high mass-change finding");
    const fimQuiet: IdentitySnapshot = { ...snap, fim: { source: "auditd", changes24h: 2 } };
    check(identityFindings(fimQuiet, snap.privilegedIds).fimState === "clean", "a wired FIM source with few changes reads clean");

    // 5) runIdentityAccess records estate findings, PII-free, and supersedes on re-run.
    const r1 = await runIdentityAccess(orgId, { store: async () => snap });
    check(r1.status === "found", `the estate run should be 'found' (MFA + FIM findings), got ${r1.status}`);
    const open1 = await prisma.insight.findMany({ where: { orgId, sourceAgent: IDENTITY_ACCESS_AGENT, status: { in: ["open", "acknowledged"] } } });
    check(open1.length === r1.findings.length && open1.length > 0, `recorded open findings (${open1.length}) should equal the result findings (${r1.findings.length})`);
    check(open1.every((i) => i.entityType === "platform" && i.entityId === orgId), "estate identity findings must be platform-scoped (entityType platform), so a client never sees them");
    check(open1.every((i) => !isOperationalFinding(i)), "identity-access findings must be classed as SECURITY findings, not operational");

    // PII must appear in no finding title or recommendation.
    const findingText = open1.map((i) => `${i.title} ${i.recommendation ?? ""}`).join(" ");
    check(!findingText.includes("@"), "no finding may contain an email address");
    check(!findingText.includes(NAME_OWNER) && !findingText.includes(NAME_MEMBER) && !/Ada Admin|Member Two/.test(findingText), "no finding may contain an account name");

    // The recorded event payload carries only counts/roles/states + opaque ids, no PII.
    const ev = await prisma.event.findFirst({ where: { orgId, source: IDENTITY_ACCESS_AGENT, type: "identity.scanned" }, orderBy: { createdAt: "desc" } });
    check(ev != null, "an identity.scanned event must be recorded");
    const evJson = JSON.stringify(ev?.payload ?? {});
    check(!evJson.includes("@"), "the event payload must contain no email address");
    check(!evJson.includes(NAME_OWNER) && !evJson.includes(NAME_MEMBER), "the event payload must contain no account name");

    // State reads back honestly; the baseline (privileged ids) was stored for next run.
    const st = await identityAccessState(orgId);
    check(st != null && st.status === "found" && st.privilegedCount === 2 && st.mfaEnforced === false, `state must read back found, 2 privileged, MFA not enforced, got ${JSON.stringify(st)}`);

    // Supersede: a second run leaves only the latest open set (no pile-up). The stored
    // baseline now equals the current set, so the second run detects no new admin.
    const r2 = await runIdentityAccess(orgId, { store: async () => snap });
    check(r2.newAdmin.state === "none", `the second run should compare against the stored baseline and find no new admin, got ${r2.newAdmin.state}`);
    const open2 = await prisma.insight.findMany({ where: { orgId, sourceAgent: IDENTITY_ACCESS_AGENT, status: { in: ["open", "acknowledged"] } } });
    check(open2.length === r2.findings.length, `after re-assessment only the latest findings stay open (got ${open2.length}, expected ${r2.findings.length}); the prior set must be superseded`);

    void owner;
  } finally {
    // cleanup
    await prisma.insight.deleteMany({ where: { orgId } });
    await prisma.event.deleteMany({ where: { orgId } });
    await prisma.auditEvent.deleteMany({ where: { orgId } });
    await prisma.user.deleteMany({ where: { orgId } });
    await prisma.org.delete({ where: { id: orgId } });
  }

  if (problems.length) {
    console.error(`IDENTITY-ACCESS FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Identity-access OK: privileged inventory at role/count (no PII loaded), MFA reported honestly (never assumed on), new-admin baseline recorded then detected against it, FIM an honest unwired hook (or a real burst finding), findings are estate security findings a client never sees, supersede on re-assessment, and no end-user PII in any finding or event payload.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
