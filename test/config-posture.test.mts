/*
 * CIS config-posture test (runs under tsx; no browser, no live network).
 *
 * The config-posture capability parses real Trivy misconfiguration output into
 * findings (only FAILING checks), aligns the severity to the curated scale (capped at
 * high so a config scanner never auto-escalates to critical), maps each to the
 * relevant CIS Control, records them as ESTATE-ONLY security findings a client never
 * sees, feeds the CIS row of the compliance alignment honestly (computed from the
 * findings), drives the agent card's live/clean/unavailable state for the estate only,
 * and supersedes on re-scan. Cleans up the throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  parseTrivyMisconfig,
  configSeverity,
  cisControlFor,
  runConfigPosture,
  configPostureState,
  configPostureHasRun,
  configScanDir,
  presentConfigFiles,
  deniedPaths,
  trivyErrorDetail,
  CONFIG_POSTURE_AGENT,
} from "@/lib/agents/config-posture";
import { externalAgentsForScope } from "@/lib/agents/control";
import { insightsForClient } from "@/lib/insights";
import { isSecurityFinding, findingType } from "@/lib/cyber";
import { computeCompliance } from "@/lib/compliance";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

// A representative `trivy fs --scanners misconfig --format json` payload, the real
// scanner's shape: two FAILING Dockerfile checks and one PASS (excluded).
const TRIVY_MISCONFIG_FIXTURE = JSON.stringify({
  Results: [
    {
      Target: "Dockerfile",
      Class: "config",
      Type: "dockerfile",
      MisconfSummary: { Successes: 18, Failures: 2, Exceptions: 0 },
      Misconfigurations: [
        {
          Type: "Dockerfile Security Check", ID: "DS002", AVDID: "AVD-DS-0002",
          Title: "Image user should not be 'root'",
          Description: "Running containers with 'root' user can lead to a container escape situation.",
          Resolution: "Add 'USER <non root user name>' line to the Dockerfile",
          Severity: "HIGH", References: ["https://avd.aquasec.com/misconfig/ds002"], Status: "FAIL",
          CauseMetadata: { Provider: "Dockerfile", Service: "general", StartLine: 145, EndLine: 145 },
        },
        {
          Type: "Dockerfile Security Check", ID: "DS026", AVDID: "AVD-DS-0026",
          Title: "No HEALTHCHECK defined",
          Resolution: "Add HEALTHCHECK instruction in your Dockerfile",
          Severity: "LOW", References: ["https://avd.aquasec.com/misconfig/ds026"], Status: "FAIL",
          CauseMetadata: { Provider: "Dockerfile", Service: "general", StartLine: 1 },
        },
        {
          ID: "DS001", AVDID: "AVD-DS-0001", Title: "a passing check",
          Severity: "MEDIUM", Status: "PASS", CauseMetadata: { Provider: "Dockerfile" },
        },
      ],
    },
  ],
});

async function main() {
  // 1) Severity alignment to the curated scale, capped at high (never auto critical).
  check(configSeverity("CRITICAL") === "high", "CRITICAL should cap at high, never drift to critical");
  check(configSeverity("HIGH") === "high", "HIGH should map to high");
  check(configSeverity("MEDIUM") === "medium", "MEDIUM should map to medium");
  check(configSeverity("LOW") === "low", "LOW should map to low");

  // 1a) CIS control derivation by provider.
  check(/CIS Docker Benchmark/.test(cisControlFor("Dockerfile", [])), "a Dockerfile check maps to the CIS Docker Benchmark");
  check(/CIS Control 4/.test(cisControlFor("unknown", [])), "an unknown provider falls back to CIS Control 4");

  // 2) The parser maps real Trivy output to findings, excluding PASS checks.
  const parsed = parseTrivyMisconfig(TRIVY_MISCONFIG_FIXTURE);
  check(parsed.length === 2, `expected 2 FAILING findings (PASS excluded), got ${parsed.length}`);
  const ds002 = parsed.find((f) => f.checkId === "AVD-DS-0002");
  check(!!ds002, "DS002 finding missing");
  check(ds002?.severity === "high", `HIGH should be high, got ${ds002?.severity}`);
  check(ds002?.target === "Dockerfile" && ds002?.line === 145, `wrong target:line: ${ds002?.target}:${ds002?.line}`);
  check(/CIS Docker Benchmark/.test(ds002?.cisControl ?? ""), `DS002 should map to the CIS Docker Benchmark, got "${ds002?.cisControl}"`);
  check(/USER/.test(ds002?.resolution ?? ""), "DS002 should carry the scanner resolution");
  const ds026 = parsed.find((f) => f.checkId === "AVD-DS-0026");
  check(ds026?.severity === "low", `LOW should be low, got ${ds026?.severity}`);

  // 3) runConfigPosture records findings as estate-only insights + a coverage event.
  const org = await prisma.org.create({ data: { name: `Config Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "Config Client", status: "active" } });

  const r = await runConfigPosture(orgId, { runTrivy: async () => TRIVY_MISCONFIG_FIXTURE });
  check(r.findings.length === 2, `runConfigPosture should surface 2 findings, got ${r.findings.length}`);
  check(r.status === "found", `a scan with findings should read "found", got ${r.status}`);
  check(r.coverage.scanners.includes("trivy-misconfig"), "coverage should record the trivy-misconfig scanner");

  const configInsights = await prisma.insight.findMany({ where: { orgId, sourceAgent: CONFIG_POSTURE_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(configInsights.length === 2, `expected 2 estate config insights, got ${configInsights.length}`);
  check(configInsights.every((i) => i.entityType === "platform" && i.entityId === orgId), "config insights must be estate-scoped (platform/orgId)");
  check(configInsights.every((i) => isSecurityFinding(i)), "config findings must be security findings (so they reach the estate index/report), not operational");
  check(configInsights.every((i) => findingType(i) === "config"), "config findings must classify as the 'config' finding type");
  check(configInsights.some((i) => /AVD-DS-0002/.test(i.title) && /Dockerfile/.test(i.recommendation ?? "") && /CIS/.test(i.recommendation ?? "")), "a config insight should carry its check id and CIS mapping");

  // 3a) The findings feed the CIS Controls row of the compliance alignment, honestly.
  const comp = computeCompliance({ findings: configInsights.map((i) => ({ id: i.id, title: i.title, type: findingType(i) })), passedTypes: [] });
  const cisRow = comp.find((c) => c.framework === "CIS Controls");
  check(!!cisRow && cisRow.status !== "Not in scope", `the CIS Controls row should be touched by config findings, got ${cisRow?.status}`);
  check(!!cisRow && cisRow.failingControls.length > 0, "the CIS Controls row should have failing control families from the config findings");

  // 4) A client NEVER sees the config findings.
  const clientFindings = await insightsForClient(orgId, client.id, []);
  check(!clientFindings.some((f) => f.sourceAgent === CONFIG_POSTURE_AGENT), "a client view leaked an estate config finding");

  // 5) The agent card is live for the estate only; a client reads roadmap.
  check(await configPostureHasRun(orgId), "configPostureHasRun should be true after a real run");
  const estCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "config-posture");
  const cliCard = (await externalAgentsForScope(orgId, { kind: "client", clientId: client.id, clientName: "Client" })).find((a) => a.id === "config-posture");
  check(estCard?.state === "live", `estate config-posture card should be live, got ${estCard?.state}`);
  check(/2 config findings mapped to CIS/.test(estCard?.note ?? ""), `estate card note should report the real finding count, got "${estCard?.note}"`);
  check(cliCard?.state === "coming-soon", `a client config-posture card should read roadmap (coming-soon), got ${cliCard?.state}`);

  // 6) A re-scan supersedes the prior set rather than piling up.
  await runConfigPosture(orgId, { runTrivy: async () => TRIVY_MISCONFIG_FIXTURE });
  const after = await prisma.insight.count({ where: { orgId, sourceAgent: CONFIG_POSTURE_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(after === 2, `a re-scan should keep the current set at 2, got ${after}`);

  // 7) A successful scan that found nothing is genuinely CLEAN (live, all clear).
  const cleanRun = await runConfigPosture(orgId, { runTrivy: async () => JSON.stringify({ Results: [{ Target: "Dockerfile", Misconfigurations: [{ ID: "DS001", AVDID: "AVD-DS-0001", Title: "ok", Severity: "LOW", Status: "PASS" }] }] }) });
  check(cleanRun.status === "clean", `a successful scan with no failing checks should read "clean", got ${cleanRun.status}`);
  check(await configPostureHasRun(orgId), "a clean scan is a successful run");
  const cleanCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "config-posture");
  check(cleanCard?.state === "live", `a clean estate scan should read live (all clear), got ${cleanCard?.state}`);

  // 8) A scanner that could not run reads "unavailable" - never clean, never live.
  const failRun = await runConfigPosture(orgId, { skip: true });
  check(failRun.status === "unavailable", `a scan that could not run must read "unavailable", got ${failRun.status}`);
  check(!(await configPostureHasRun(orgId)), "a scan that could not run is NOT a successful run");
  const failCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "config-posture");
  check(failCard?.state === "unavailable", `a failed estate scan should read unavailable, got ${failCard?.state}`);
  check(!/no config findings|all clear|nothing found/i.test(failCard?.note ?? ""), "a failed scan must never read as a clean bill of health");
  const failClient = (await externalAgentsForScope(orgId, { kind: "client", clientId: client.id, clientName: "Client" })).find((a) => a.id === "config-posture");
  check(failClient?.state === "coming-soon", "a client always reads config-posture as roadmap");

  // 9) ERROR SURFACING: a scanner that runs but errors surfaces the REAL underlying
  //    error in the state, the card note and a coverage finding.
  const errRun = await runConfigPosture(orgId, { runTrivy: async () => ({ stdout: "", stderr: "FATAL failed to download checks bundle from ghcr.io" }) });
  check(errRun.status === "unavailable", "a scanner that errors reads unavailable");
  const errState = await configPostureState(orgId);
  check(/checks bundle/.test(errState?.error ?? ""), `the state should carry the real error, got: ${errState?.error}`);
  const errCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "config-posture");
  check(/checks bundle/.test(errCard?.note ?? ""), `the card note should carry the real error, got: ${errCard?.note}`);
  const cov = await prisma.insight.findMany({ where: { orgId, sourceAgent: CONFIG_POSTURE_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(cov.length === 1 && /coverage unavailable/i.test(cov[0].title) && /checks bundle/.test(cov[0].recommendation ?? ""), "a coverage finding should carry the real error");

  // 10) RAW-ERROR SURFACING + HARDENING: the exact denied path is extracted from
  //     Trivy stderr and carried into the finding evidence, and an unreadable file
  //     degrades to a PARTIAL result, never a total failure or a clean bill.
  const PERM_STDERR = "2024-01-01T00:00:00Z\tWARN\tFailed to open file: open /app/config/secret.yaml: permission denied";
  check(deniedPaths(PERM_STDERR).includes("/app/config/secret.yaml"), `deniedPaths must extract the exact denied path, got ${JSON.stringify(deniedPaths(PERM_STDERR))}`);
  check(/\/app\/config\/secret\.yaml/.test(trivyErrorDetail(PERM_STDERR, "fallback")), "trivyErrorDetail must preserve the exact denied path, not just say permission denied");
  check(trivyErrorDetail("", "the scanner was unavailable") === "the scanner was unavailable", "with no stderr, trivyErrorDetail falls back to the generic message");

  // 10a) Permission denied with NO usable result -> unavailable, the real denied path
  //      surfaced in the coverage finding evidence and the card note.
  const denyRun = await runConfigPosture(orgId, { runTrivy: async () => ({ stdout: "", stderr: PERM_STDERR }) });
  check(denyRun.status === "unavailable", `a permission-denied scan with no result reads unavailable, got ${denyRun.status}`);
  const denyState = await configPostureState(orgId);
  check(/\/app\/config\/secret\.yaml/.test(denyState?.error ?? ""), `the state must carry the exact denied path, got: ${denyState?.error}`);
  const denyCov = await prisma.insight.findMany({ where: { orgId, sourceAgent: CONFIG_POSTURE_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(denyCov.length === 1 && /coverage unavailable/i.test(denyCov[0].title) && /\/app\/config\/secret\.yaml/.test(denyCov[0].recommendation ?? ""), "the coverage finding must carry the exact denied path, not just permission denied");

  // 10b) Permission denied but the scan STILL produced a result over the readable
  //      targets -> a PARTIAL result: the misconfig findings stand plus an honest
  //      partial-coverage finding that names the skipped path; never a clean bill.
  const partialRun = await runConfigPosture(orgId, { runTrivy: async () => ({ stdout: TRIVY_MISCONFIG_FIXTURE, stderr: PERM_STDERR }) });
  check(partialRun.status === "found", `a partial scan that still found misconfigs reads found, got ${partialRun.status}`);
  check(partialRun.coverage.notScanned.some((n) => /partial:/.test(n) && /secret\.yaml/.test(n)), "coverage must record the partial skipped path");
  const partialIns = await prisma.insight.findMany({ where: { orgId, sourceAgent: CONFIG_POSTURE_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(partialIns.length === 3, `partial scan should record 2 misconfig findings + 1 partial-coverage finding, got ${partialIns.length}`);
  const partialNote = partialIns.find((i) => /partial coverage/i.test(i.title));
  check(!!partialNote && /\/app\/config\/secret\.yaml/.test(partialNote.recommendation ?? ""), "the partial-coverage finding must name the exact skipped path");
  check(!!partialNote && /no clean bill is implied/i.test(partialNote.recommendation ?? ""), "the partial-coverage finding must state no clean bill is implied over the skipped paths");
  const partialState = await configPostureState(orgId);
  check(partialState?.status === "found", "a partial scan with findings is a real found run, not unavailable");

  // 11) IaC SCAN TARGET: the scan dir resolves from the explicit override, then the env,
  //     then the conventional in-image path; the present-files reader recognises the
  //     Dockerfile, compose and k8s yaml that the image copies in.
  check(configScanDir("/app") === join("/app", ".korrith-config"), "configScanDir defaults to <cwd>/.korrith-config");
  check(configScanDir("/app", "/x/cfg") === "/x/cfg", "an explicit override wins");
  process.env.KORRITH_CONFIG_SCAN_DIR = "/env/cfg";
  check(configScanDir("/app") === "/env/cfg", "the env path is used when set and no override");
  delete process.env.KORRITH_CONFIG_SCAN_DIR;
  const iacDir = mkdtempSync(join(tmpdir(), "korrith-iac-"));
  writeFileSync(join(iacDir, "Dockerfile"), "FROM node:22-alpine\nUSER root\n");
  writeFileSync(join(iacDir, "compose.yml"), "services:\n  app:\n    image: app\n");
  mkdirSync(join(iacDir, "k8s"));
  writeFileSync(join(iacDir, "k8s", "deploy.yaml"), "apiVersion: apps/v1\n");
  const present = presentConfigFiles(iacDir);
  check(present.includes("Dockerfile") && present.includes("compose.yml") && present.some((f) => /k8s\/deploy\.yaml/.test(f)), `presentConfigFiles must find the Dockerfile, compose and k8s yaml, got ${JSON.stringify(present)}`);
  check(presentConfigFiles(mkdtempSync(join(tmpdir(), "korrith-empty-"))).length === 0, "an empty directory has no config files");

  // 11a) The real on-disk scan points Trivy at the IaC directory and names the present
  //      files in coverage (the scanned IaC, not the whole working tree).
  const iacRun = await runConfigPosture(orgId, { configDir: iacDir, runTrivy: async (args) => {
    // The scan target Trivy is pointed at must be the IaC directory, not the cwd.
    if (!args.includes(iacDir)) throw new Error(`expected the scan target to be the IaC dir ${iacDir}, got args ${JSON.stringify(args)}`);
    return TRIVY_MISCONFIG_FIXTURE;
  } });
  check(iacRun.status === "found", `the IaC scan should read found, got ${iacRun.status}`);
  check(iacRun.coverage.scanned.some((s) => /infrastructure-as-code/i.test(s) && /Dockerfile/.test(s)), `coverage should name the scanned IaC files, got ${JSON.stringify(iacRun.coverage.scanned)}`);

  // 11b) PRESENCE GATE (real runner): when the IaC directory genuinely carries no config
  //      files, the capability reads an honest "config files not present" unavailable
  //      with the real reason, never a clean bill over an empty directory.
  const emptyDir = mkdtempSync(join(tmpdir(), "korrith-noiac-"));
  const noIac = await runConfigPosture(orgId, { configDir: emptyDir });
  check(noIac.status === "unavailable", `no IaC present must read unavailable, got ${noIac.status}`);
  const noIacState = await configPostureState(orgId);
  check(/config files present|infrastructure-as-code config files/i.test(noIacState?.error ?? ""), `the state must carry the real "config files not present" reason, got: ${noIacState?.error}`);
  const noIacCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "config-posture");
  check(noIacCard?.state === "unavailable", `an empty IaC dir reads unavailable on the estate card, got ${noIacCard?.state}`);
  check(!/no config findings|all clear|nothing found|no misconfigurations/i.test(noIacCard?.note ?? ""), "the not-present state must never read as a clean bill");

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`CONFIG-POSTURE FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Config-posture OK: parses real Trivy misconfiguration output (FAILING checks only), aligns severity to the curated scale (capped at high), maps each finding to a CIS Control, records estate-only security findings a client never sees, feeds the CIS row of the compliance alignment honestly, drives the agent card live/clean/unavailable for the estate only, and supersedes on re-scan.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
