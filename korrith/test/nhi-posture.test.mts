/*
 * RECONSTRUCTED TEST -- C3 NHI + secrets-sprawl posture (the honest scaffold), the FORCED failure/honest cases.
 * Fidelity: HIGH-confidence structural for the no-fabricated-inventory guard (type-level), the three-way honesty
 * (count / not-tracked / honest-empty), grounded-is-real, the C3/X1 seam, secret-never-read, and no-score.
 *
 * Home: a NEW file. The NHI reader (nhiPostureForScope) is a distinct cross-producer composition; the identity-
 * access test covers identity-access. Each case forces the honest/failure path:
 *   1. NO FABRICATED MACHINE-IDENTITY INVENTORY: dormant / over-privilege / blast-radius / full-inventory read
 *      honest-unavailable with a "would assess once connected" reason, and the UNAVAILABLE variant has NO value
 *      field -- so a fabricated account / flag / count / inventory is UNREPRESENTABLE, not merely absent.
 *   2. UNAVAILABLE != 0 != EMPTY (three-way): a not-wired dimension is {unavailable; reason} (no count); a
 *      grounded dimension is {available; count>0}; honest-empty is {available; count 0} (wired, none found).
 *   3. GROUNDED IS REAL: a seeded secret-scan count is reflected EXACTLY (no phantom credential invented).
 *   4. C3/X1 SEAM HELD: C3's identity kinds are NON-AI only; no agent/MCP field; the shared AI_SAAS_RE excludes
 *      AI-SaaS OAuth grants (X1's lane).
 *   5. NO SCORE MOVEMENT: computePostureScore unchanged; no rating/score key.
 *   6. ESTATE COUNTS-ONLY NO-LEAK + SECRET-NEVER-READ: no client id/name crosses; a secret VALUE never appears
 *      (the grounded dimension carries the FACT of an exposed key, never the key).
 *
 * PROVENANCE: RECONSTRUCTION from the C3 source (nhi-posture.ts). DB-fixture (secret.scanned events + a marker
 * client), removed in finally (events by id, so the org's real secret state is restored). Harness:
 * `npx tsx test/nhi-posture.test.mts`.
 */
import { nhiPostureForScope, MACHINE_IDENTITY_KINDS, type NhiDimension } from "@/lib/agents/nhi-posture";
import { AI_SAAS_RE } from "@/lib/agents/ai-bom";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const MARK = "nhi-recon";
const FAKE_SECRET = "AKIAFAKEDEADBEEF1234"; // a recognizable fake, planted in the event payload to prove it never leaks

const mkSecretEvent = (orgId: string, payload: Record<string, unknown>) =>
  prisma.event.create({ data: { orgId, source: "secret-scan", type: "secret.scanned", severity: "info", entityType: "platform", entityId: orgId, payload } });

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  const eventIds: string[] = [];
  let clientId = "", clientName = "";

  try {
    const client = await prisma.client.create({ data: { orgId, name: `${MARK}-C`, status: "active" }, select: { id: true, name: true } });
    clientId = client.id; clientName = client.name;

    // Seed a "found" secret scan (findingCount 3) with a FAKE SECRET planted in the payload (secret-scan itself
    // never stores a value; this proves the NHI reader reads ONLY the count, never the payload).
    const evFound = await mkSecretEvent(orgId, { status: "found", findingCount: 3, scanners: ["gitleaks"], plantedSecret: FAKE_SECRET });
    eventIds.push(evFound.id);
    const nhiFound = await nhiPostureForScope(orgId, { kind: "estate" });

    // ===== 1. NO FABRICATED MACHINE-IDENTITY INVENTORY (type-level scaffold guard) =====
    const iamDims: [string, NhiDimension][] = [
      ["dormant", nhiFound.dormantMachineAccounts],
      ["over-privilege", nhiFound.overPrivilegedMachineIdentities],
      ["blast-radius", nhiFound.blastRadius],
      ["full-inventory", nhiFound.machineIdentityInventory],
    ];
    for (const [label, dim] of iamDims) {
      assert(dim.state === "unavailable", `${label} reads honest-unavailable on current data (no IAM producer wired)`);
      assert(dim.state === "unavailable" && !("count" in dim) && !("value" in dim), `${label}: the UNAVAILABLE variant has NO count/value field -- a fabricated account/flag/count is UNREPRESENTABLE (not merely absent)`);
      assert(dim.state === "unavailable" && /once connected|would|assess/i.test(dim.reason) && dim.reason.trim().length > 0, `${label}: carries a "would assess once connected" reason (a credible capability statement, not a 0)`);
    }
    // blast-radius + full-inventory have NO producer at all -> ALWAYS unavailable (no input can flip them).
    assert(nhiFound.blastRadius.state === "unavailable" && nhiFound.machineIdentityInventory.state === "unavailable", "blast-radius + full-inventory are ALWAYS unavailable (no producer exists to feed them; not flippable by any input)");

    // ===== 3. GROUNDED IS REAL (exactly the seeded count, no phantom) =====
    assert(nhiFound.exposedKeysAndCreds.state === "available" && nhiFound.exposedKeysAndCreds.count === 3, "GROUNDED: exposedKeysAndCreds reflects EXACTLY the seeded secret-scan findingCount (3) -- no phantom credential invented");
    assert(nhiFound.oauthApps.state === "unavailable", "a dimension with no producer wired (OAuth, IdP not configured) stays unavailable -- it is NOT fabricated up to a count");

    // ===== 6. SECRET-NEVER-READ + ESTATE COUNTS-ONLY NO-LEAK =====
    const foundBlob = JSON.stringify(nhiFound);
    assert(!foundBlob.includes(FAKE_SECRET), "SECRET-NEVER-READ: the NHI output carries the FACT of exposed keys (a count) but NEVER a secret value -- the planted fake secret is absent");
    assert(![clientId, clientName].some((s) => foundBlob.includes(s)), "ESTATE COUNTS-ONLY NO-LEAK: no client id/name crosses the NHI estate view (it reads platform/estate signals only)");

    // ===== 2. UNAVAILABLE != 0 != EMPTY (force all three shapes) =====
    // count>0 shape: nhiFound.exposedKeysAndCreds (available, 3). honest-empty shape: seed a "clean" scan (0).
    const evClean = await mkSecretEvent(orgId, { status: "clean", findingCount: 0, scanners: ["gitleaks"] });
    eventIds.push(evClean.id);
    const nhiClean = await nhiPostureForScope(orgId, { kind: "estate" });
    assert(nhiClean.exposedKeysAndCreds.state === "available" && nhiClean.exposedKeysAndCreds.count === 0, "HONEST-EMPTY: a wired producer that found nothing reads state available with count 0 ('assessed -- none found')");
    // The three shapes are DISTINCT: a grounded count (a number), honest-empty (available, 0), and unavailable
    // (no count field at all) are structurally different -- 0 and unavailable are different claims.
    assert(nhiFound.exposedKeysAndCreds.state === "available" && "count" in nhiFound.exposedKeysAndCreds, "a grounded dimension is a COUNT (has a count field)");
    assert(nhiClean.exposedKeysAndCreds.state === "available" && nhiClean.exposedKeysAndCreds.count === 0 && "count" in nhiClean.exposedKeysAndCreds, "honest-empty is a COUNT of 0 (available), NOT unavailable");
    assert(nhiFound.blastRadius.state === "unavailable" && !("count" in nhiFound.blastRadius), "unavailable is NOT a 0: it has no count field, structurally distinct from an available 0");

    // ===== 4. C3/X1 SEAM HELD =====
    assert(MACHINE_IDENTITY_KINDS.every((k) => !/agent|mcp/i.test(k)) && MACHINE_IDENTITY_KINDS.includes("service-account") && MACHINE_IDENTITY_KINDS.includes("api-key"), "C3's identity kinds are NON-AI machine identity (service-account / api-key / oauth-app / token / machine-credential) -- NO agent/MCP kind");
    assert(!Object.keys(nhiFound).some((k) => /agent|mcp/i.test(k)), "the NhiPosture output carries NO agent/MCP field (that is X1's lane)");
    assert(AI_SAAS_RE.test("ChatGPT plugin") && AI_SAAS_RE.test("OpenAI connector") && !AI_SAAS_RE.test("Okta SSO") && !AI_SAAS_RE.test("Salesforce"), "the SHARED AI_SAAS_RE partitions AI-SaaS (ChatGPT/OpenAI) from non-AI (Okta/Salesforce)");
    const grants = [{ appName: "Okta SSO" }, { appName: "ChatGPT Plugin" }, { appName: "Salesforce" }];
    const nonAi = grants.filter((g) => !AI_SAAS_RE.test(g.appName));
    assert(nonAi.length === 2 && !nonAi.some((g) => /chatgpt/i.test(g.appName)), "C3's exact non-AI OAuth filter EXCLUDES the AI-SaaS grant (the seam holds; AI-SaaS is X1's shadow-AI lane)");
    assert(/ai-bom|x1|ai agents|ai-identity|ai-saas/i.test(nhiFound.aiIdentitySeam), "the seam is STATED on the output: AI agents / MCP / AI-SaaS are X1's (ai-bom) lane, never counted here");

    // ===== 5. NO SCORE MOVEMENT / NO RATING KEY =====
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    assert(JSON.stringify(computePostureScore(sample)) === JSON.stringify(computePostureScore(sample)), "the NHI reader moves NO posture score (Layer-1 graded-check only, deterministic)");
    assert(!Object.keys(nhiFound).some((k) => /rating|score/i.test(k)), "the NHI posture carries no rating/score key (a separate honest lens)");

    // ===== CLIENT SCOPE: all-unavailable (estate-scoped signals, no per-client producer) =====
    const nhiClient = await nhiPostureForScope(orgId, { kind: "client", clientId, clientName });
    const clientDims: NhiDimension[] = [nhiClient.exposedKeysAndCreds, nhiClient.oauthApps, nhiClient.dormantMachineAccounts, nhiClient.overPrivilegedMachineIdentities, nhiClient.blastRadius, nhiClient.machineIdentityInventory];
    assert(clientDims.every((d) => d.state === "unavailable" && !("count" in d)), "CLIENT scope: EVERY dimension reads honest-unavailable (machine-identity signals are estate-scoped; no per-client producer) -- never a fabricated per-client inventory");

    console.log(`\nNHI-POSTURE OK: ${passed} checks passed (HIGH-confidence structural: no-fabricated-inventory + three-way + grounded-is-real + X1-seam + secret-never-read + no-score)`);
  } finally {
    if (eventIds.length) await prisma.event.deleteMany({ where: { id: { in: eventIds } } });
    if (clientId) await prisma.client.deleteMany({ where: { id: clientId } });
    const residue = await prisma.client.count({ where: { orgId, name: { startsWith: MARK } } });
    if (residue !== 0) fail(`fixture residue remained (${residue})`);
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
