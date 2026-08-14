/*
 * RECONSTRUCTED TEST — crypto-inventory at-rest honesty ("no fabricated clean").
 * Fidelity: HIGH — directly verifiable against the recovered Phase-D code.
 *
 * PROVENANCE: the canonical test/ was never in the prod-runtime recovery and GitHub
 * (the canonical source) is suspended, so this is a faithful RECONSTRUCTION from the
 * living docs (KorrithMasterDoc.md 2026-06-29 at-rest honesty fix; Korrith-Layer-1-3-
 * Backlog.md), not a restore of the original bytes. It is verifiable, not a mere
 * regression lock: the property is provable from the recovered source itself
 * (crypto-inventory.ts:206-221 for the row rendering, :370-378 for the assurance gap;
 * deep-check-readers.ts estateAtRestStatus/readAtRestFlag for the flag reading).
 *
 * THE HONEST-STATE PROPERTY (the fix that flipped the old fabricated-clean assertion):
 *   1. The app cannot independently read disk/DB at-rest encryption. The
 *      KORRITH_DB_ATREST_ENCRYPTED / KORRITH_BACKUP_ATREST_ENCRYPTED flags are
 *      operator/deploy ASSERTIONS that echo themselves, not a verified reading.
 *   2. So an at-rest row NEVER renders as a plain "enabled" (a fabricated clean, the
 *      worst failure for this product). An asserted-enabled flag renders as
 *      "operator-asserted as enabled, not independently verified"; an asserted-disabled
 *      flag as "operator-asserted as NOT enabled..."; an unsupplied flag as "not
 *      verifiable from the application layer (unavailable, not clean)". EVERY case is
 *      state "unavailable", never "read".
 *   3. Because the row is never a verified read, the assurance-gap finding ("At-rest
 *      encryption status not independently verifiable") FIRES rather than being
 *      suppressed — even when the operator asserts enabled.
 *
 * Harness: run by `npx tsx test/crypto-inventory.test.mts` (gate step 2). The pure
 * checks need no DB; the end-to-end render calls cryptoInventoryForScope, which is
 * READ-ONLY (no DB writes), so nothing to clean up beyond restoring process.env.
 * Exit 0 on pass, non-zero on the first failed check.
 */
import {
  deriveCryptoFindings,
  cryptoInventoryForScope,
  type PrimitiveRow,
} from "@/lib/agents/crypto-inventory";
import { estateAtRestStatus } from "@/lib/agents/deep-check-readers";
import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) =>
  assert(JSON.stringify(a) === JSON.stringify(b), m);

const NOW = new Date("2026-07-01T00:00:00.000Z");
const GAP_TITLE = /at-rest encryption status not independently verifiable/i;

// The exact rows atRestRow(crypto-inventory.ts:214-219) produces, per operator flag.
const ENABLED_VALUE = "operator-asserted as enabled, not independently verified (no host/storage reading)";
const DISABLED_VALUE = "operator-asserted as NOT enabled, not independently verified";
const UNSET_VALUE = "not verifiable from the application layer (unavailable, not clean)";

async function main() {
  // ---- (1) estateAtRestStatus: the operator flags are read, never invented (pure) ----
  eq(estateAtRestStatus({ KORRITH_DB_ATREST_ENCRYPTED: "true" }), { database: "enabled", backup: null },
    "estateAtRestStatus reads an asserted-enabled db flag and an unset backup flag");
  eq(estateAtRestStatus({ KORRITH_DB_ATREST_ENCRYPTED: "false", KORRITH_BACKUP_ATREST_ENCRYPTED: "enabled" }),
    { database: "disabled", backup: "enabled" }, "estateAtRestStatus reads disabled/enabled flags");
  eq(estateAtRestStatus({}), { database: null, backup: null },
    "estateAtRestStatus returns null (honest-unavailable) when neither flag is supplied");

  // ---- (2) deriveCryptoFindings: the assurance gap FIRES on unverifiable at-rest (pure) ----
  const assertedEnabledRows: PrimitiveRow[] = [
    { name: "database at-rest encryption", value: ENABLED_VALUE, state: "unavailable" },
    { name: "off-box backup at-rest encryption", value: ENABLED_VALUE, state: "unavailable" },
  ];
  const enabledFindings = deriveCryptoFindings([], [], { state: "read", rows: assertedEnabledRows }, { classicalDomains: 0, totalDomains: 0 });
  const gap = enabledFindings.find((f) => GAP_TITLE.test(f.title));
  assert(!!gap, "the assurance-gap finding FIRES even when at-rest is operator-asserted ENABLED (the assertion does not suppress it)");
  assert(!!gap && /2 layers/.test(gap.title), "the assurance-gap finding counts both at-rest layers");
  assert(!!gap && /not independent verification|neither independently confirmed present nor clean/i.test(gap.recommendation),
    "the finding states an operator assertion is not independent verification");

  // No fabricated clean anywhere in the honest rows: never state 'read', never a bare 'enabled'.
  assert(assertedEnabledRows.every((r) => r.state === "unavailable"),
    "at-rest rows are state 'unavailable', never 'read' (never a verified clean)");
  assert(assertedEnabledRows.every((r) => r.value.trim().toLowerCase() !== "enabled"),
    "the at-rest value is never the bare 'enabled' string (no fabricated clean)");

  // A disabled/unset mix still fires the gap (the point is unverifiability, not the flag value).
  const disabledRows: PrimitiveRow[] = [
    { name: "database at-rest encryption", value: DISABLED_VALUE, state: "unavailable" },
    { name: "off-box backup at-rest encryption", value: UNSET_VALUE, state: "unavailable" },
  ];
  assert(deriveCryptoFindings([], [], { state: "read", rows: disabledRows }, { classicalDomains: 0, totalDomains: 0 }).some((f) => GAP_TITLE.test(f.title)),
    "the assurance-gap finding fires for disabled/unavailable at-rest too");

  // ---- (2b) Control: the gap is DRIVEN by the honest unavailable state, not spurious ----
  const noAtRest = deriveCryptoFindings([], [], { state: "read", rows: [{ name: "password hashing", value: "bcrypt", state: "read" }] }, { classicalDomains: 0, totalDomains: 0 });
  assert(!noAtRest.some((f) => GAP_TITLE.test(f.title)),
    "the assurance-gap finding does NOT fire when there is no unverifiable at-rest layer (not spurious)");
  const roadmap = deriveCryptoFindings([], [], { state: "roadmap", rows: [] }, { classicalDomains: 0, totalDomains: 0 });
  assert(!roadmap.some((f) => /at-rest/i.test(f.title)),
    "no at-rest finding is emitted for a client (section 3 is roadmap, not read)");

  // ---- (3) End-to-end render through cryptoInventoryForScope(estate), read-only ----
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const estate: ActiveScope = { kind: "estate" };
  const savedDb = process.env.KORRITH_DB_ATREST_ENCRYPTED;
  const savedBackup = process.env.KORRITH_BACKUP_ATREST_ENCRYPTED;
  try {
    // Case A: operator asserts BOTH layers enabled — must still render honest, never a plain enabled.
    process.env.KORRITH_DB_ATREST_ENCRYPTED = "true";
    process.env.KORRITH_BACKUP_ATREST_ENCRYPTED = "true";
    const invA = await cryptoInventoryForScope(org.id, estate, { now: NOW });
    const atRestA = invA.primitives.rows.filter((r) => /at-rest/i.test(r.name));
    assert(atRestA.length === 2, "the estate inventory renders both at-rest rows");
    assert(atRestA.every((r) => r.state === "unavailable"),
      "rendered at-rest rows are state 'unavailable', never 'read' (operator-asserted-enabled is NOT a verified read)");
    assert(atRestA.every((r) => /operator-asserted as enabled, not independently verified/i.test(r.value)),
      "operator-asserted-enabled renders as 'not independently verified', NEVER a plain 'enabled' (no fabricated clean)");
    assert(atRestA.every((r) => r.value.trim().toLowerCase() !== "enabled"),
      "the rendered at-rest value is never the bare 'enabled' string");
    assert(invA.findings.some((f) => GAP_TITLE.test(f.title)),
      "end-to-end: the assurance-gap finding surfaces even when the operator asserts enabled (not suppressed)");

    // Case B: neither flag supplied — honest-unavailable, never clean.
    delete process.env.KORRITH_DB_ATREST_ENCRYPTED;
    delete process.env.KORRITH_BACKUP_ATREST_ENCRYPTED;
    const invB = await cryptoInventoryForScope(org.id, estate, { now: NOW });
    const atRestB = invB.primitives.rows.filter((r) => /at-rest/i.test(r.name));
    assert(atRestB.length === 2 && atRestB.every((r) => r.state === "unavailable" && /unavailable, not clean|not verifiable/i.test(r.value)),
      "unset at-rest renders honest-unavailable ('unavailable, not clean'), never enabled");
    assert(invB.findings.some((f) => GAP_TITLE.test(f.title)),
      "end-to-end: the assurance-gap finding surfaces when at-rest is unset");
  } finally {
    // Restore process.env exactly (this test only mutated these two keys) and disconnect.
    if (savedDb === undefined) delete process.env.KORRITH_DB_ATREST_ENCRYPTED; else process.env.KORRITH_DB_ATREST_ENCRYPTED = savedDb;
    if (savedBackup === undefined) delete process.env.KORRITH_BACKUP_ATREST_ENCRYPTED; else process.env.KORRITH_BACKUP_ATREST_ENCRYPTED = savedBackup;
    await prisma.$disconnect();
  }

  console.log(`\nCRYPTO-INVENTORY AT-REST HONESTY OK: ${passed} checks passed (HIGH fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
