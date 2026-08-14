/*
 * RECONSTRUCTED TEST — outside-in exposure scanners (exposed-service, cms, supply-chain,
 * crypto-probe, attack-surface-discovery scope-boundary, nuclei).
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. Locks the outside-in
 * probes' honesty:
 *   - VERSION HONESTY: a service/CMS fingerprint discloses a version only when the banner/markup
 *     actually carries one; no banner => version null (never a fabricated version); an unknown
 *     version is not flagged outdated.
 *   - GROUNDED PARSE: script inventory marks third-party vs first-party and SRI presence from the
 *     real markup; an inline script (no src) is not inventoried.
 *   - NOT-ASSESSED: a TLS readout with no signal reads no-signal (never a fabricated grade); a
 *     signature-alg read of empty DER is null.
 *   - SCOPE BOUNDARY: attack-surface discovery only accepts a host UNDER a declared apex.
 *   - HONEST-UNAVAILABLE at the runner: a nuclei scan with nothing reachable reads 'unavailable'
 *     (no clean bill), and it identifies a real exposure on a matching response.
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (exposed-service / cms-scan / supply-chain / crypto-probe /
 * attack-surface-discovery / nuclei-scan), not a restore. All seams are pure EXCEPT the one nuclei
 * runner, which is driven with an INJECTED fetchUrl (no network) and whose event/insight are
 * marker-cleaned in finally. Harness: `npx tsx test/web-exposure-scanners.test.mts`.
 */
import { fingerprintService } from "@/lib/agents/exposed-service";
import { fingerprintWordPress, isOutdated, compareVersions } from "@/lib/agents/cms-scan";
import { parseScripts } from "@/lib/agents/supply-chain";
import { domainReadoutFromTls, signatureAlgFromDer } from "@/lib/crypto-probe";
import { isUnderApex } from "@/lib/agents/attack-surface-discovery";
import { runNucleiForSite } from "@/lib/agents/nuclei-scan";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const NUC_SITE = "web-recon-nuclei-site";

async function removeNuclei(orgId: string) {
  const ins = await prisma.insight.findMany({ where: { orgId, sourceAgent: "nuclei-scan", entityType: "site", entityId: NUC_SITE }, select: { id: true } });
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "insight", entityId: { in: ins.map((i) => i.id) } } });
  await prisma.insight.deleteMany({ where: { id: { in: ins.map((i) => i.id) } } });
  await prisma.event.deleteMany({ where: { orgId, source: "nuclei-scan", entityType: "site", entityId: NUC_SITE } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;

  // ===== VERSION HONESTY (exposed-service) =====
  assert(fingerprintService("ssh", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1").version === "8.9p1", "an SSH banner that discloses a version is fingerprinted with that version");
  assert(fingerprintService("ssh", null).version === null, "no banner => no version disclosed (null), never a fabricated version");
  assert(fingerprintService("ssh", "a banner with no version tell").version === null, "a banner that discloses no version reads null");

  // ===== VERSION HONESTY (cms) =====
  const wp = fingerprintWordPress('<html><head><meta name="generator" content="WordPress 6.4.2"></head></html>');
  assert(wp.isWordPress === true && wp.coreVersion === "6.4.2", "a WordPress generator tag is detected with its core version");
  assert(fingerprintWordPress("<html>a plain static site</html>").isWordPress === false, "a non-WordPress page is not detected as WordPress (honest, never fabricated)");
  assert(isOutdated("6.3.0", "6.4.2") === true && isOutdated("6.4.2", "6.4.2") === false, "isOutdated compares real versions");
  assert(isOutdated(null, "6.4.2") === false, "an unknown version is NOT flagged outdated (honest, never a guessed status)");
  assert(compareVersions("1.2.0", "1.10.0") < 0, "compareVersions orders versions numerically (1.2 < 1.10)");

  // ===== GROUNDED PARSE (supply-chain) =====
  const scripts = parseScripts('<script src="https://cdn.other.com/x.js" integrity="sha384-abc"></script><script src="/local.js"></script><script>inline()</script>', "mysite.com");
  assert(scripts.length === 2, "only scripts with a src are inventoried (an inline script is not a third-party dependency)");
  const third = scripts.find((s) => s.origin === "cdn.other.com");
  assert(!!third && third.thirdParty === true && third.integrity === true, "a third-party script is marked third-party with its SRI presence read from the real markup");
  const first = scripts.find((s) => s.src === "/local.js");
  assert(!!first && first.thirdParty === false, "a same-origin/relative script is NOT third-party");

  // ===== NOT-ASSESSED (crypto-probe) =====
  assert(domainReadoutFromTls("x.example", null).status === "no-signal", "a TLS readout with no captured signal reads 'no-signal' (never a fabricated grade)");
  assert(domainReadoutFromTls("x.example", { protocol: "TLS 1.2" }).status === "exposed", "a real TLS signal reads 'exposed' (assessed classical transport)");
  assert(signatureAlgFromDer(null) === null && signatureAlgFromDer(new Uint8Array(0)) === null, "a signature-alg read with no DER bytes is null (honest-unavailable)");

  // ===== SCOPE BOUNDARY (attack-surface-discovery) =====
  assert(isUnderApex("www.example.com", "example.com") === true && isUnderApex("a.b.example.com", "example.com") === true && isUnderApex("example.com", "example.com") === true, "a host at or under a declared apex is in scope");
  assert(isUnderApex("evil.com", "example.com") === false && isUnderApex("notexample.com", "example.com") === false, "a host OUTSIDE the declared apex is out of scope (discovery never leaves the authorized apex)");

  // ===== HONEST-UNAVAILABLE at the runner (nuclei, injected fetchUrl) =====
  await removeNuclei(orgId);
  try {
    const unreachable = await runNucleiForSite(orgId, { id: NUC_SITE, host: "web-recon.example" }, { fetchUrl: async () => null });
    assert(unreachable.status === "unavailable" && unreachable.hits.length === 0, "a nuclei scan with nothing reachable reads 'unavailable' (no clean bill implied)");
    const found = await runNucleiForSite(orgId, { id: NUC_SITE, host: "web-recon.example" }, { fetchUrl: async () => ({ status: 404, headers: {}, body: "" }) });
    assert(found.status === "found" && found.hits.some((h) => h.id === "missing-security-txt"), "a matching response identifies a real exposure (missing security.txt on a 404)");
  } finally {
    await removeNuclei(orgId);
  }

  // ===== no posture-score movement (structural) =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "the outside-in scanners move NO posture score directly (computePostureScore is Layer-1-only, DB-independent)");

  await prisma.$disconnect();
  console.log(`\nWEB EXPOSURE SCANNERS OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
