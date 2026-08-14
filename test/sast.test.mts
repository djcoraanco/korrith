/*
 * SAST (Semgrep) test (runs under tsx; no browser, no live network).
 *
 * The SAST capability parses real Semgrep JSON output into REDACTED findings (rule
 * id + file:line + the rule's safe message, never the matched source line), aligns
 * the severity to the curated scale (ERROR->high, WARNING->medium, INFO->low; never
 * an auto critical), records them as ESTATE-ONLY security insights a client never
 * sees, drives the agent card's honest live/clean/unavailable state for the estate
 * only, and supersedes on re-scan. Cleans up the throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import {
  parseSemgrep,
  sastSeverity,
  runSast,
  sastState,
  sastHasRun,
  SAST_AGENT,
} from "@/lib/agents/sast";
import { externalAgentsForScope } from "@/lib/agents/control";
import { insightsForClient } from "@/lib/insights";
import { isSecurityFinding } from "@/lib/cyber";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

// A representative `semgrep --json` payload, the real scanner's shape. The "lines"
// field carries the matched SOURCE line (with a secret-shaped token) exactly as
// Semgrep emits it; the runner must NEVER store or surface it.
const SECRET_IN_SOURCE = "const apiKey = 'AKIAEXAMPLE1234567890'";
const SEMGREP_FIXTURE = JSON.stringify({
  results: [
    {
      check_id: "scripts.semgrep-rules.security-audit.korrith-tls-reject-unauthorized-disabled",
      path: "src/lib/agents/cert-watch.ts",
      start: { line: 32, col: 5 },
      end: { line: 32, col: 30 },
      extra: {
        message: "Disabling certificate verification (rejectUnauthorized:false) defeats TLS trust.",
        severity: "ERROR",
        metadata: { cwe: "CWE-295: Improper Certificate Validation", owasp: "A07:2021 Identification and Authentication Failures" },
        lines: "    rejectUnauthorized: false,",
      },
    },
    {
      check_id: "scripts.semgrep-rules.security-audit.korrith-weak-hash-md5-sha1",
      path: "/app/src/lib/hash.ts",
      start: { line: 8, col: 10 },
      end: { line: 8, col: 40 },
      extra: {
        message: "MD5 and SHA1 are broken for security use.",
        severity: "WARNING",
        metadata: { cwe: "CWE-327: Use of a Broken or Risky Cryptographic Algorithm", owasp: "A02:2021 Cryptographic Failures" },
        // A secret-shaped source line: it must never reach a stored finding.
        lines: `    ${SECRET_IN_SOURCE}`,
      },
    },
  ],
  errors: [],
  paths: { scanned: ["src"] },
});

async function main() {
  // 1) Severity alignment to the curated scale, never an auto critical.
  check(sastSeverity("ERROR") === "high", "ERROR should map to high");
  check(sastSeverity("WARNING") === "medium", "WARNING should map to medium");
  check(sastSeverity("INFO") === "low", "INFO should map to low");
  check(sastSeverity("CRITICAL") === "low", "an unknown raw severity must not drift the scale up to critical");

  // 2) The parser maps real Semgrep output to redacted findings.
  const parsed = parseSemgrep(SEMGREP_FIXTURE);
  check(parsed.length === 2, `expected 2 findings, got ${parsed.length}`);
  const tls = parsed.find((f) => f.ruleId === "korrith-tls-reject-unauthorized-disabled");
  check(!!tls, "tls finding missing");
  check(tls?.file === "src/lib/agents/cert-watch.ts" && tls?.line === 32, `wrong file:line: ${tls?.file}:${tls?.line}`);
  check(tls?.severity === "high", `ERROR should be high, got ${tls?.severity}`);
  check(tls?.cwe === "CWE-295: Improper Certificate Validation", `wrong cwe: ${tls?.cwe}`);
  const hash = parsed.find((f) => f.ruleId === "korrith-weak-hash-md5-sha1");
  check(hash?.severity === "medium", `WARNING should be medium, got ${hash?.severity}`);
  // The absolute /app prefix is stripped to a repo-relative path.
  check(hash?.file === "src/lib/hash.ts", `absolute path prefix should be stripped, got ${hash?.file}`);
  // REDACTION: the matched source line (and its secret) must never appear anywhere
  // in a parsed finding.
  const blob = JSON.stringify(parsed);
  check(!blob.includes("AKIAEXAMPLE1234567890"), "a parsed finding leaked the matched source line / secret");
  check(!blob.includes("rejectUnauthorized: false"), "a parsed finding leaked the matched source line");

  // 3) runSast records findings as estate-only insights + a coverage event.
  const org = await prisma.org.create({ data: { name: `SAST Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "SAST Client", status: "active" } });

  const r = await runSast(orgId, { runSemgrep: async () => SEMGREP_FIXTURE });
  check(r.findings.length === 2, `runSast should surface 2 findings, got ${r.findings.length}`);
  check(r.status === "found", `a scan with findings should read "found", got ${r.status}`);
  check(r.coverage.scanners.includes("semgrep"), "coverage should record the semgrep scanner");

  const sastInsights = await prisma.insight.findMany({ where: { orgId, sourceAgent: SAST_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(sastInsights.length === 2, `expected 2 estate SAST insights, got ${sastInsights.length}`);
  check(sastInsights.every((i) => i.entityType === "platform" && i.entityId === orgId), "SAST insights must be estate-scoped (platform/orgId)");
  check(sastInsights.every((i) => isSecurityFinding(i)), "SAST findings must be security findings (so they reach the estate index/report), not operational");
  check(sastInsights.some((i) => /korrith-tls-reject/.test(i.title) && /cert-watch\.ts:32/.test(i.title)), "a SAST insight should carry its rule id and file:line");
  // REDACTION end to end: no stored insight (title or recommendation) carries the
  // matched source line or the secret it contained.
  const insightBlob = JSON.stringify(sastInsights);
  check(!insightBlob.includes("AKIAEXAMPLE1234567890"), "a stored SAST insight leaked a secret-bearing source line");
  check(!insightBlob.includes("rejectUnauthorized: false"), "a stored SAST insight leaked the matched source line");

  // 4) A client NEVER sees the SAST findings.
  const clientFindings = await insightsForClient(orgId, client.id, []);
  check(!clientFindings.some((f) => f.sourceAgent === SAST_AGENT), "a client view leaked an estate SAST finding");

  // 5) The agent card is live for the estate only; a client reads roadmap.
  check(await sastHasRun(orgId), "sastHasRun should be true after a real run");
  const estCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "sast");
  const cliCard = (await externalAgentsForScope(orgId, { kind: "client", clientId: client.id, clientName: "Client" })).find((a) => a.id === "sast");
  check(estCard?.state === "live", `estate sast card should be live, got ${estCard?.state}`);
  check(/2 code findings/.test(estCard?.note ?? ""), `estate card note should report the real finding count, got "${estCard?.note}"`);
  check(cliCard?.state === "coming-soon", `a client sast card should read roadmap (coming-soon), got ${cliCard?.state}`);

  // 6) A re-scan supersedes the prior set rather than piling up.
  await runSast(orgId, { runSemgrep: async () => SEMGREP_FIXTURE });
  const after = await prisma.insight.count({ where: { orgId, sourceAgent: SAST_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(after === 2, `a re-scan should keep the current set at 2, got ${after}`);

  // 7) A successful scan that found nothing is genuinely CLEAN (live, all clear).
  const cleanRun = await runSast(orgId, { runSemgrep: async () => JSON.stringify({ results: [], errors: [] }) });
  check(cleanRun.status === "clean", `a successful scan with no findings should read "clean", got ${cleanRun.status}`);
  check(await sastHasRun(orgId), "a clean scan is a successful run");
  const cleanState = await sastState(orgId);
  check(cleanState?.status === "clean", `sastState should read clean, got ${cleanState?.status}`);
  const cleanCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "sast");
  check(cleanCard?.state === "live", `a clean estate scan should read live (all clear), got ${cleanCard?.state}`);

  // 8) A scanner that could not run reads "unavailable" - never clean, never live.
  const failRun = await runSast(orgId, { skip: true });
  check(failRun.status === "unavailable", `a scan that could not run must read "unavailable", got ${failRun.status}`);
  check(failRun.findings.length === 0, "a failed scan reports no findings");
  check(!(await sastHasRun(orgId)), "a scan that could not run is NOT a successful run");
  const failCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "sast");
  check(failCard?.state === "unavailable", `a failed estate scan should read unavailable, got ${failCard?.state}`);
  check(!/no code findings|all clear|nothing found/i.test(failCard?.note ?? ""), "a failed scan must never read as a clean bill of health");
  const failClient = (await externalAgentsForScope(orgId, { kind: "client", clientId: client.id, clientName: "Client" })).find((a) => a.id === "sast");
  check(failClient?.state === "coming-soon", "a client always reads sast as roadmap");

  // 9) ERROR SURFACING: a scanner that runs but errors surfaces the REAL underlying
  //    error in the state, the card note and a coverage finding.
  const errRun = await runSast(orgId, { runSemgrep: async () => ({ stdout: "", stderr: "Unix_error: Permission denied open /tmp/semgrep/settings.yml" }) });
  check(errRun.status === "unavailable", "a scanner that errors reads unavailable");
  const errState = await sastState(orgId);
  check(/Permission denied/.test(errState?.error ?? ""), `the state should carry the real error, got: ${errState?.error}`);
  const errCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "sast");
  check(/Permission denied/.test(errCard?.note ?? ""), `the card note should carry the real error, got: ${errCard?.note}`);
  const cov = await prisma.insight.findMany({ where: { orgId, sourceAgent: SAST_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(cov.length === 1 && /coverage unavailable/i.test(cov[0].title) && /Permission denied/.test(cov[0].recommendation ?? ""), "a coverage finding should carry the real error");

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`SAST FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("SAST OK: parses real Semgrep output into redacted findings (rule + file:line + safe message, never the source line), aligns severity to the curated scale (never an auto critical), records estate-only security findings a client never sees, drives the agent card live/clean/unavailable for the estate only, and supersedes on re-scan.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
