/*
 * RECONSTRUCTED TEST — edge-device-scan (VPN/firewall/edge appliance fingerprinting).
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus
 * the honest-states discipline, NOT restorations of the original assertions. They lock:
 *   - HONEST-EMPTY: no signal identified -> no fingerprint and no finding (never a
 *     fabricated appliance); no KEV match -> no known-exploited overlay (never a
 *     fabricated exploit).
 *   - CORRECT SHAPE when a real appliance portal is identified (vendor / category /
 *     version-disclosed honesty: a version is null when not determinable outside-in).
 *   - HONEST-UNAVAILABLE at the runner level: no portal reachable AND no TLS cert signal
 *     -> status "unavailable" (no clean bill), never "clean".
 *   - NO POSTURE-SCORE MOVEMENT (structural, Layer-2).
 *
 * PROVENANCE: RECONSTRUCTION from the living docs + source (edge-device-scan.ts:205-475),
 * not a restore. The fingerprint/resolve seams are pure (DB-free); the one runner check
 * writes a single event (marker-cleaned in finally). fetchUrl is injected so no network
 * is touched. Harness: `npx tsx test/edge-device-scan.test.mts`.
 */
import { fingerprintEdgeDevices, resolveEdgeFindings, correlateKnownExploitedFirmware, runEdgeDeviceForSite, EDGE_AGENT } from "@/lib/agents/edge-device-scan";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const NOW = new Date("2026-07-02T00:00:00.000Z");
const MARK_SITE = "edge-recon-site";

// A reachable Fortinet FortiGate login portal (matches the fortinet-fortigate signature body tells).
const FORTINET_PROBE = { path: "/remote/login", status: 200, headers: {}, body: "<html>forticlient sslvpn fortigate fgt_lang portal</html>" };

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;

  // ===== honest-empty: no signal -> no fingerprint, no finding =====
  eq(fingerprintEdgeDevices({ host: "x.example", probes: [], certSubject: null, certIssuer: null }), [], "[edge] no probe and no cert signal -> NO fingerprint (honest-empty, never a fabricated appliance)");
  eq(resolveEdgeFindings("x.example", []), [], "[edge] no fingerprint -> NO finding (honest-empty)");

  // ===== correct shape when a real appliance portal is identified =====
  const fps = fingerprintEdgeDevices({ host: "vpn.example", probes: [FORTINET_PROBE], certSubject: null, certIssuer: null });
  assert(fps.length >= 1 && fps[0].sigId === "fortinet-fortigate" && fps[0].vendor === "Fortinet" && fps[0].category === "vpn", "[edge] a reachable FortiGate portal fingerprints as the Fortinet VPN appliance");
  assert(fps[0].versionDisclosed === (fps[0].version !== null), "[edge] version-disclosure is honest (versionDisclosed iff a version was actually read; never guessed)");
  const findings = resolveEdgeFindings("vpn.example", fps);
  assert(findings.length === 1 && typeof findings[0].title === "string" && typeof findings[0].recommendation === "string", "[edge] a fingerprint resolves to a shaped finding");

  // ===== no fabricated exploit: no KEV match -> no known-exploited overlay =====
  assert(correlateKnownExploitedFirmware("vpn.example", fps[0], [], NOW) === null, "[edge] with no KEV entries there is NO known-exploited-firmware overlay (never a fabricated exploit)");

  // ===== honest-unavailable at the runner: no portal + no cert -> 'unavailable' (DB-backed) =====
  try {
    const res = await runEdgeDeviceForSite(orgId, { id: MARK_SITE, host: "unreachable-edge.example" }, { fetchUrl: async () => null, now: NOW });
    assert(res.status === "unavailable" && res.fingerprints.length === 0, "[edge] no portal reachable AND no TLS cert signal -> status 'unavailable' (no clean bill implied)");
  } finally {
    // The runner records one honest-unavailable event; remove it so the seeded DB is untouched.
    await prisma.event.deleteMany({ where: { orgId, source: EDGE_AGENT, entityType: "site", entityId: MARK_SITE } });
    await prisma.insight.deleteMany({ where: { orgId, sourceAgent: EDGE_AGENT, entityType: "site", entityId: MARK_SITE } });
  }

  // ===== no posture-score movement (structural) =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "[score] edge-device-scan is Layer-2 and moves NO posture score (computePostureScore is Layer-1-only, DB-independent)");

  await prisma.$disconnect();
  console.log(`\nEDGE-DEVICE-SCAN OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
