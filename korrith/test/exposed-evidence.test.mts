/*
 * Finding-detail S4 Stage 6 -- the exposed reader also-writes structured evidence. THE FACT-RECOVERY
 * payoff: site-posture computes a full per-service ExposedServiceAssessment (product, version, EOL,
 * CVEs with KEV/EPSS, credential posture) then DISCARDS it into a generic one-line finding. Stage 6
 * persists that discarded assessment. Invariants:
 *   - the title/recommendation TEXT (the generic one-liner) is byte-for-byte unchanged (the S2/S3
 *     extractors, untouched until S7, still parse service + port from it); and
 *   - the evidence carries the FULL recovered assessment -- facts PRESENT in evidence yet ABSENT
 *     from the text (the recovery); honest-null when the assessment did not determine a fact.
 * It also exercises the OTHER half of the S0 plumbing: the direct-createInsight write path.
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness (DB-backed): `npx tsx test/exposed-evidence.test.mts` with .env.test loaded.
 */
import { buildExposedServiceInsight } from "@/lib/agents/site-posture";
import type { ExposedServiceAssessment } from "@/lib/agents/exposed-service";
import type { ExposedEvidence } from "@/lib/finding-evidence-schema";
import { findingRemediationSteps } from "@/lib/finding-evidence";
import { createInsight } from "@/lib/insights";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const MARK = "s4stage6-exposed-evidence";

// A richly-assessed service (mysql): product, version, EOL, a KEV CVE -- all discarded from the text today.
const MYSQL: ExposedServiceAssessment = { port: 3306, service: "mysql", risk: "high", product: "mysql", version: "5.7.20", versionDisclosed: true, fingerprintSource: "handshake", eol: { kind: "eol", reason: null, eolDate: "2020-10-21", latestCycle: "8.0" }, cves: [{ id: "CVE-2021-1111", severity: "high", onKev: true, epss: { probability: 0.5, percentile: 0.9 }, badge: "on CISA KEV" }], cveState: "found", cveReason: null, credentialPosture: "not-assessed-authorization-required" };
// A sparse service (ssh): nothing disclosed -> honest nulls / empty CVEs.
const SSH: ExposedServiceAssessment = { port: 22, service: "ssh", risk: "low", product: null, version: null, versionDisclosed: false, fingerprintSource: "no banner (version not disclosed)", eol: { kind: "not-assessed", reason: "version not disclosed", eolDate: null, latestCycle: null }, cves: [], cveState: "not-applicable", cveReason: "version not disclosed", credentialPosture: "not-assessed-authorization-required" };

const EXPOSED_MULTI = [{ service: "mysql", port: 3306, risk: "high" }, { service: "ssh", port: 22, risk: "low" }];
const EXPOSED_SSH = [{ service: "ssh", port: 22, risk: "low" }];

// EXACT pre-Stage-6 text (the generic one-liner), byte-for-byte.
const T_MULTI = "example.com exposed services: mysql (:3306), ssh (:22)";
const R_HIGH = "Restrict these services to a private network or VPN and never expose database or ftp ports publicly, confirm a firewall rule limits access, and re-scan to verify the port is closed. Where a CVE or end-of-life version is flagged, patch or upgrade the service first. CIS Control 4 (secure configuration) and 12 (network infrastructure).";
const T_SSH = "example.com exposed service: ssh (:22)";
const R_LOW = "Restrict SSH to a bastion or VPN, confirm a firewall rule limits access, and re-scan to verify the port is closed. Where a CVE or end-of-life version is flagged, patch or upgrade the service first. CIS Control 4 (secure configuration) and 12 (network infrastructure).";

async function main() {
  const built = buildExposedServiceInsight("example.com", EXPOSED_MULTI, [MYSQL, SSH])!;
  const evidence = built.evidence as unknown as ExposedEvidence;

  // ===== 1. TEXT BYTE-FOR-BYTE UNCHANGED (the generic one-liner) =====
  assert(built.title === T_MULTI, "1: multi-service title byte-for-byte unchanged (plural 'services')");
  assert(built.recommendation === R_HIGH, "1b: high-risk recommendation byte-for-byte unchanged");
  const ssh = buildExposedServiceInsight("example.com", EXPOSED_SSH, [SSH])!;
  assert(ssh.title === T_SSH && ssh.recommendation === R_LOW, "1c: single-service (ssh, low) title + recommendation byte-for-byte unchanged (singular 'service')");

  // ===== 2. the UNTOUCHED S2 exposed extractor still parses service + port for EVERY service =====
  const steps = findingRemediationSteps({ sourceAgent: "site-posture", title: built.title, recommendation: built.recommendation })!;
  assert(steps.some((s) => s === "Restrict mysql on port 3306 to a private network or VPN.") && steps.some((s) => s === "Restrict ssh on port 22 to a private network or VPN."), "2: the text extractor still recovers each service + port from the unchanged text");

  // ===== 3. THE RECOVERY -- evidence carries the FULL assessment the text DISCARDS =====
  assert(evidence.type === "exposed" && evidence.services.length === 2, "3: evidence carries an array of all exposed services (one finding, several services)");
  const my = evidence.services.find((s) => s.service === "mysql")!;
  assert(my.product === "mysql" && my.version === "5.7.20", "3b: RECOVERED product + version are in evidence");
  assert(my.eol != null && my.eol.eolDate === "2020-10-21" && my.eol.latestCycle === "8.0", "3c: RECOVERED EOL date + latest cycle are in evidence");
  assert(my.cves.length === 1 && my.cves[0].id === "CVE-2021-1111" && my.cves[0].onKev === true && my.cves[0].epss?.probability === 0.5, "3d: RECOVERED CVE with KEV/EPSS is in evidence");
  // The payoff, proven: these recovered facts are ABSENT from the text (which is the generic one-liner).
  for (const fact of ["5.7.20", "CVE-2021-1111", "2020-10-21", "8.0"]) assert(!built.title.includes(fact) && !built.recommendation.includes(fact), `3e: recovered fact '${fact}' is PRESENT in evidence but ABSENT from the text (the fact-recovery payoff)`);

  // ===== 4. HONEST NULL -- a service the assessment could not determine carries nulls / empty CVEs =====
  const sh = evidence.services.find((s) => s.service === "ssh")!;
  assert(sh.product === null && sh.version === null, "4: undisclosed product/version -> null in evidence (never invented)");
  assert(sh.eol === null, "4b: an unassessed EOL -> eol: null (never a fabricated date)");
  assert(Array.isArray(sh.cves) && sh.cves.length === 0, "4c: no CVEs -> cves: [] (honest-empty)");
  assert(sh.credentialPosture === "not-assessed-authorization-required", "4d: the honest authorization-gated credential posture is carried");

  // ===== 5. no findings when nothing is exposed; no em/en dash in evidence string values =====
  assert(buildExposedServiceInsight("example.com", [], []) === null, "5: nothing exposed -> no finding (null)");
  for (const s of evidence.services) for (const v of [s.service, s.product ?? "", s.version ?? "", s.eol?.eolDate ?? "", ...s.cves.map((c) => c.id)]) assert(!/[—–]/.test(v), `5b: no em/en dash in exposed evidence value ${JSON.stringify(v)}`);

  // ===== 6. the direct-createInsight write path carries evidence (the OTHER half of S0 plumbing) =====
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) fail("no org in the test DB (seed required)");
  const orgId = org!.id;
  await prisma.insight.deleteMany({ where: { orgId, title: { startsWith: MARK } } });
  const created = await createInsight({ orgId, title: `${MARK} ${built.title}`, severity: built.severity, sourceAgent: "site-posture", entityType: "site", entityId: "estate", recommendation: built.recommendation, evidence: built.evidence, actorType: "argus" });
  const row = await prisma.insight.findUnique({ where: { id: created.id }, select: { evidence: true } });
  const persisted = row?.evidence as unknown as ExposedEvidence | null;
  assert(persisted != null && persisted.type === "exposed" && persisted.services.length === 2, "6: the direct createInsight path persisted the ExposedEvidence (S0 plumbing carries evidence)");
  assert(persisted!.services.find((s) => s.service === "mysql")?.version === "5.7.20", "6b: the recovered facts round-trip through the createInsight write path");
  await prisma.insight.deleteMany({ where: { orgId, title: { startsWith: MARK } } });

  console.log(`\nEXPOSED EVIDENCE (S4 S6) OK: ${passed} checks passed`);
  await prisma.$disconnect();
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
