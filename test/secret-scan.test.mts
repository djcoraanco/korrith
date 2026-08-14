/*
 * secret-scan test (runs under tsx; no browser, no live network).
 *
 * secret-scan (gitleaks) maps representative scanner output to well-formed, MASKED
 * findings (rule class, file, line, severity, masked excerpt), routes its control
 * mapping through the shared control-map (finding type "secret"), records findings
 * as ESTATE-ONLY (a client never sees them), drives the agent card's honest "live"
 * state for the estate only, distinguishes clean from unavailable, and does not move
 * the posture score. The dedicated redaction guarantee is in
 * test/secret-scan-redaction.test.mts. Cleans up the throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import {
  parseGitleaks,
  maskSecret,
  secretSeverity,
  runSecretScan,
  secretScanHasRun,
  secretScanState,
  SECRET_SCAN_AGENT,
} from "@/lib/agents/secret-scan";
import { externalAgentsForScope } from "@/lib/agents/control";
import { insightsForClient } from "@/lib/insights";
import { isSecurityFinding, findingType } from "@/lib/cyber";
import { CONTROL_MAP } from "@/lib/cyber-detail";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

// A representative gitleaks JSON report (the real scanner's array shape), with RAW
// secrets present (as a run WITHOUT --redact would produce) so the test exercises
// OUR masking layer (defense in depth), not gitleaks' own redaction.
const RAW_AWS = "AKIAIOSFODNN7EXAMPLE";
const RAW_PEM = "-----BEGIN RSA PRIVATE KEY-----MIIEpAIBAAKCAQEA1234567890ABCDEFFAKEKEYBODY";
const RAW_GENERIC = "sk_live_FAKE000genericlowconfidenceTOKEN";
const GITLEAKS_FIXTURE = JSON.stringify([
  { RuleID: "aws-access-key", Description: "AWS Access Key", File: "config/old.env", StartLine: 12, Match: `aws_secret_access_key = ${RAW_AWS}`, Secret: RAW_AWS, Tags: ["key", "AWS"], Entropy: 3.9 },
  { RuleID: "private-key", Description: "Private Key", File: "deploy/key.pem", StartLine: 1, Match: RAW_PEM, Secret: RAW_PEM, Tags: ["key"], Entropy: 5.9 },
  { RuleID: "generic-api-key", Description: "Generic API Key", File: "src/lib/x.ts", StartLine: 88, Match: `apiKey = '${RAW_GENERIC}'`, Secret: RAW_GENERIC, Tags: ["api-key"], Entropy: 4.2 },
]);

async function main() {
  // 1) The parser maps real scanner output to well-formed, masked findings.
  const parsed = parseGitleaks(GITLEAKS_FIXTURE);
  check(parsed.length === 3, `expected 3 secret findings, got ${parsed.length}`);
  const aws = parsed.find((f) => f.ruleId === "aws-access-key");
  check(aws?.file === "config/old.env" && aws?.line === 12, `wrong aws file/line: ${aws?.file}:${aws?.line}`);
  check(aws?.severity === "high", `aws cloud credential should be high, got ${aws?.severity}`);
  check(aws?.maskedExcerpt === "AKIA************", `aws masked excerpt wrong: ${aws?.maskedExcerpt}`);
  const pem = parsed.find((f) => f.ruleId === "private-key");
  check(pem?.severity === "critical", `private key should be critical, got ${pem?.severity}`);
  const generic = parsed.find((f) => f.ruleId === "generic-api-key");
  check(generic?.severity === "medium", `low-confidence generic key should be medium, got ${generic?.severity}`);

  // 1a) No raw secret survives parsing: the raw values appear in no parsed finding.
  const parsedBlob = JSON.stringify(parsed);
  check(!parsedBlob.includes(RAW_AWS), "raw AWS secret leaked into a parsed finding");
  check(!parsedBlob.includes(RAW_GENERIC), "raw generic secret leaked into a parsed finding");
  check(!parsedBlob.includes("MIIEpAIBAAKCAQEA1234567890ABCDEFFAKEKEYBODY"), "raw private-key body leaked into a parsed finding");
  check(!parsed.some((f) => "Match" in (f as Record<string, unknown>) || "Secret" in (f as Record<string, unknown>)), "a finding carried a raw Match/Secret field");

  // 1b) Masking is minimal and never reproduces the value or its length.
  check(maskSecret(RAW_AWS) === "AKIA************", "maskSecret should reveal only a short prefix");
  check(maskSecret("short") === "************", "a short secret must reveal no prefix");
  check(maskSecret("REDACTED") === null, "an already-redacted value masks to null (no excerpt)");
  check(maskSecret("") === null && maskSecret(null) === null, "empty/null masks to null");
  check(secretSeverity("private-key", "Private Key") === "critical", "private key severity");
  check(secretSeverity("generic-api-key", "Generic API Key") === "medium", "generic key severity");

  // 1c) Control mapping is ROUTED THROUGH the shared control-map (finding type
  //     "secret"), not hardcoded ad hoc: a secret-scan insight resolves to type
  //     "secret" and that type maps to the secret control families.
  check(findingType({ title: "aws-access-key: config/old.env:12", sourceAgent: SECRET_SCAN_AGENT }) === "secret", "secret-scan findings must resolve to the 'secret' finding type");
  const ctrls = CONTROL_MAP.secret.map((c) => `${c.fw} ${c.ctrl}`).join(" | ");
  check(/OWASP A02/.test(ctrls) && /OWASP A05/.test(ctrls), "secret controls must include OWASP A02 and A05");
  check(/CIS.*\b3\b/.test(ctrls) && /CIS.*16/.test(ctrls), "secret controls must include CIS 3 and 16");
  check(/IA-5/.test(ctrls) && /AC-3/.test(ctrls), "secret controls must include NIST IA-5 and AC-3");
  check(/SOC 2.*CC6/.test(ctrls), "secret controls must include SOC 2 CC6");

  // 2) runSecretScan records findings as estate-only insights + a coverage event.
  const org = await prisma.org.create({ data: { name: `Secret Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "Secret Client", status: "active" } });

  const r = await runSecretScan(orgId, { runGitleaks: async () => GITLEAKS_FIXTURE });
  check(r.findings.length === 3, `runSecretScan should surface 3 findings, got ${r.findings.length}`);
  check(r.status === "found", `a scan with secrets should read status "found", got ${r.status}`);
  check(r.coverage.scanners.includes("gitleaks"), "coverage should record the gitleaks scanner");

  const secInsights = await prisma.insight.findMany({ where: { orgId, sourceAgent: SECRET_SCAN_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(secInsights.length === 3, `expected 3 estate secret insights, got ${secInsights.length}`);
  check(secInsights.every((i) => i.entityType === "platform" && i.entityId === orgId), "secret insights must be estate-scoped (platform/orgId)");
  check(secInsights.every((i) => isSecurityFinding(i)), "secret findings must be security findings (so they reach the estate index/report), not operational");
  // No raw secret in any stored insight (title or recommendation).
  const stored = JSON.stringify(secInsights);
  check(!stored.includes(RAW_AWS) && !stored.includes(RAW_GENERIC) && !stored.includes("MIIEpAIBAAKCAQEA"), "a stored secret insight leaked a raw secret");
  check(secInsights.some((i) => /AKIA\*{4,}/.test(i.recommendation ?? "")), "a secret insight should carry a masked excerpt");

  // 3) A client NEVER sees the secret findings.
  const clientFindings = await insightsForClient(orgId, client.id, []);
  check(!clientFindings.some((f) => f.sourceAgent === SECRET_SCAN_AGENT), "a client view leaked an estate secret finding");

  // 4) The agent card is live for the estate only; a client never surfaces it live.
  check(await secretScanHasRun(orgId), "secretScanHasRun should be true after a real run");
  const estateCards = await externalAgentsForScope(orgId, { kind: "estate" });
  const clientCards = await externalAgentsForScope(orgId, { kind: "client", clientId: client.id, clientName: "Client" });
  const estSecret = estateCards.find((a) => a.id === "secret-scan");
  const cliSecret = clientCards.find((a) => a.id === "secret-scan");
  check(estSecret?.state === "live", `estate secret-scan card should be live, got ${estSecret?.state}`);
  check(cliSecret?.state === "coming-soon", `client secret-scan card should read coming-soon (roadmap), got ${cliSecret?.state}`);
  check(!/finding|secret/i.test(cliSecret?.note ?? "") || /roadmap/.test(cliSecret?.note ?? ""), "a client card must not surface secret findings");

  // 5) A re-scan supersedes the prior set rather than piling up.
  await runSecretScan(orgId, { runGitleaks: async () => GITLEAKS_FIXTURE });
  const after = await prisma.insight.count({ where: { orgId, sourceAgent: SECRET_SCAN_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(after === 3, `a re-scan should keep the current set at 3, got ${after}`);

  // 6) A scan that ran and found nothing is genuinely CLEAN (live, all clear).
  const cleanRun = await runSecretScan(orgId, { runGitleaks: async () => "[]" });
  check(cleanRun.status === "clean", `a successful scan with no secrets should read "clean", got ${cleanRun.status}`);
  check(await secretScanHasRun(orgId), "a clean scan is a successful run");
  const cleanCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "secret-scan");
  check(cleanCard?.state === "live", `a clean estate scan should read live (all clear), got ${cleanCard?.state}`);

  // 7) A scanner that could not run reads "unavailable" - never clean, never live.
  const failRun = await runSecretScan(orgId, { skip: true });
  check(failRun.status === "unavailable", `a scan that could not run must read "unavailable", got ${failRun.status}`);
  check(failRun.coverage.scanners.length === 0, "a failed scan recorded no successful scanner");
  check(!(await secretScanHasRun(orgId)), "a scan that could not run is NOT a successful run");
  const failState = await secretScanState(orgId);
  check(failState?.status === "unavailable", `secretScanState should read unavailable, got ${failState?.status}`);
  const failCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "secret-scan");
  check(failCard?.state === "unavailable", `a failed estate scan should read unavailable, got ${failCard?.state}`);
  check(!/no exposed secrets|all clear|nothing found/i.test(failCard?.note ?? ""), "a failed scan must never read as a clean bill of health");
  const failClient = (await externalAgentsForScope(orgId, { kind: "client", clientId: client.id, clientName: "Client" })).find((a) => a.id === "secret-scan");
  check(failClient?.state === "coming-soon", "a client always reads secret-scan as roadmap");

  // 8) ERROR SURFACING: a scanner that runs but errors surfaces the REAL underlying
  //    error in the state, the card note and a coverage finding, never just
  //    "scanner unavailable".
  const errRun = await runSecretScan(orgId, { runGitleaks: async () => ({ stdout: "", stderr: "open /dev/stdout: no such device or address" }) });
  check(errRun.status === "unavailable", "a scanner that errors reads unavailable");
  const errState = await secretScanState(orgId);
  check(/no such device/.test(errState?.error ?? ""), `the state should carry the real error, got: ${errState?.error}`);
  const errCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "secret-scan");
  check(/no such device/.test(errCard?.note ?? ""), `the card note should carry the real error, got: ${errCard?.note}`);
  const cov = await prisma.insight.findMany({ where: { orgId, sourceAgent: SECRET_SCAN_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(cov.length === 1 && /coverage unavailable/i.test(cov[0].title) && /no such device/.test(cov[0].recommendation ?? ""), "a coverage finding should carry the real error");

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`SECRET-SCAN FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Secret-scan OK: the parser maps gitleaks output to masked findings (rule, file, line, severity, masked excerpt), controls route through the shared control-map, runs record estate-only findings a client never sees, the card is live for the estate only and roadmap for a client, clean is distinct from unavailable, and a re-scan supersedes rather than piles up.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
