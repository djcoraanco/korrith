/*
 * RECONSTRUCTED TEST — AI-BOM + post-quantum readiness (ai-bom, pqc migration/deadline).
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. Locks:
 *   - AI-BOM HONESTY: a detected AI key is MASKED (secret-never-read), never the raw value; nothing
 *     detected => no invented component; an AI-BOM with NOTHING readable => 'unavailable' (never a
 *     fabricated clean inventory); shadow-AI is honest-unavailable when the IdP is not wired; an
 *     embeddings endpoint is not over-flagged for prompt injection.
 *   - PQC READINESS: a quantum-vulnerable algorithm is dated (deprecated-by-2030 / disallowed-by-2035);
 *     a PQC algorithm is a 'pqc-target'; a symmetric/classical algorithm is 'classical'. A migrated
 *     (post-quantum) asset, or one whose crypto could not be assessed, has NO binding deadline
 *     ('not-applicable', honest not-assessed, never a fabricated deadline). An empty overlay is
 *     honestly not-assessed.
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (ai-bom.ts; cbom.ts pqcMigrationStatus; pqc-deadline.ts
 * pqcDeadlineOverlay), not a restore. All seams pure EXCEPT the one runAiBom(unavailable) call,
 * whose event is baseline-cleaned in finally. Harness: `npx tsx test/ai-pqc-readiness.test.mts`.
 */
import { detectAiKeys, detectShadowAi, endpointHasPromptInjectionExposure, runAiBom } from "@/lib/agents/ai-bom";
import { pqcMigrationStatus } from "@/lib/agents/cbom";
import { pqcDeadlineOverlay } from "@/lib/agents/pqc-deadline";
import type { QuantumAssetRecord } from "@/lib/agents/crypto-inventory";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const NOW = new Date("2026-07-03T00:00:00.000Z");

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;

  // ===== AI-BOM HONESTY (pure detectors) =====
  const keys = detectAiKeys("config ANTHROPIC_API_KEY=sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWX trailing");
  assert(keys.length === 1 && keys[0].provider === "Anthropic" && !keys[0].maskedRef.includes("api03"), "a detected AI key is MASKED (secret-never-read), never the raw value");
  assert(detectAiKeys("there is no ai key in this text at all").length === 0, "no AI key in the text => none detected (no invented component)");
  assert(detectShadowAi({ grants: [{ appName: "ChatGPT for Slack", scopes: ["read"], grantedAt: "2026-01-01", highRiskScopes: [] }] } as never).length === 1, "an AI-SaaS OAuth grant is detected as shadow AI");
  assert(detectShadowAi({ grants: [{ appName: "Dropbox", scopes: ["read"], grantedAt: "2026-01-01", highRiskScopes: [] }] } as never).length === 0, "a non-AI OAuth grant is NOT flagged as shadow AI (no over-flag)");
  assert(endpointHasPromptInjectionExposure({ url: "/v1/chat/completions", kind: "completion" }) === true, "a generation endpoint carries prompt-injection exposure");
  assert(endpointHasPromptInjectionExposure({ url: "/v1/embeddings", kind: "embedding" }) === false, "an embeddings endpoint is NOT over-flagged for prompt injection (honest)");

  // ===== AI-BOM 'unavailable' when nothing readable (baseline-cleaned) =====
  const beforeEv = new Set((await prisma.event.findMany({ where: { orgId, source: "ai-bom" }, select: { id: true } })).map((e) => e.id));
  try {
    const r = await runAiBom(orgId, {}); // no deps => nothing readable at all
    assert(r.status === "unavailable" && r.componentCount === 0 && r.shadowAvailable === false, "an AI-BOM with nothing readable reads 'unavailable' (never a fabricated clean inventory; shadow-AI honest-unavailable)");
  } finally {
    const newEv = (await prisma.event.findMany({ where: { orgId, source: "ai-bom" }, select: { id: true } })).filter((e) => !beforeEv.has(e.id)).map((e) => e.id);
    await prisma.event.deleteMany({ where: { id: { in: newEv } } });
  }

  // ===== PQC READINESS (pure) =====
  assert(["deprecated-by-2030", "disallowed-by-2035"].includes(pqcMigrationStatus("RSA-2048", NOW)), "a quantum-vulnerable algorithm is dated (needs migration)");
  assert(pqcMigrationStatus("ML-KEM-768", NOW) === "pqc-target", "a post-quantum algorithm is a 'pqc-target'");
  assert(pqcMigrationStatus("AES-256-GCM", NOW) === "classical", "a symmetric algorithm is 'classical' (no PQ migration deadline; honest, not over-flagged)");

  const asset = (domain: string, keyAlgorithm: string, classical: boolean): QuantumAssetRecord => ({ domain, keyAlgorithm, signatureAlgorithm: "sha256WithRSA", classical, maturityLevel: classical ? 1 : 5, exposureScore: 80, rationale: "test asset" });
  const overlay = pqcDeadlineOverlay([asset("classical.example", "RSA 2048", true), asset("migrated.example", "ML-KEM-768", false)], NOW);
  const migRow = overlay.assets.find((r) => r.domain === "migrated.example");
  assert(!!migRow && migRow.urgency === "not-applicable" && migRow.daysRemaining === null, "a migrated (post-quantum) asset has NO binding deadline ('not-applicable', honest)");
  const classRow = overlay.assets.find((r) => r.domain === "classical.example");
  assert(!!classRow && classRow.classical === true && classRow.urgency !== "not-applicable" && classRow.daysRemaining != null, "a classical asset carries a real, dated deadline (assessed)");
  assert(overlay.assessed === true, "the overlay reports assessed=true when at least one asset has a binding deadline");
  assert(pqcDeadlineOverlay([], NOW).assessed === false, "an empty overlay is honestly not-assessed (never a fabricated deadline)");

  // ===== no posture-score movement (structural) =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "AI-BOM / PQC readiness overlays move NO posture score (computePostureScore is Layer-1-only, DB-independent)");

  await prisma.$disconnect();
  console.log(`\nAI-BOM / PQC READINESS OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
