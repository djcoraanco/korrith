/*
 * Host-compromise S4 -- the host_compromise alert rule. Proves the NOTIFICATION-layer honesty gate (the mirror
 * of the collector honesty rule): an immediate typed alert fires on a REAL found compromise, and NEVER on an
 * honest coverage gap (unavailable/stale). Deduped per (capability, host) so a repeated compromise raises one
 * alert, not a stream. Always recorded in-app; the injected dispatch captures the send without a live webhook.
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness (DB-backed): `npx tsx test/host-compromise-alert.test.mts` with .env.test loaded.
 */
import { reconcileAgentEvidenceFindings } from "@/lib/agents/host-agent-findings";
import type { DispatchFn } from "@/lib/alerts";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const MARK = "s4hcalert";
const NOW = new Date("2026-08-01T00:00:00.000Z");

// A capturing dispatch: records every alert send, returns a non-live channel marker.
function capturer() {
  const sent: Parameters<DispatchFn>[0][] = [];
  const dispatch: DispatchFn = async (a) => { sent.push(a); return "test-capture"; };
  return { sent, dispatch };
}

async function removeFixtures(orgId: string) {
  const host = `${MARK}-host`;
  await prisma.alert.deleteMany({ where: { orgId, dedupeKey: { contains: host } } });
  const src = { contains: `::${host}` };
  const ins = await prisma.insight.findMany({ where: { orgId, sourceAgent: src }, select: { id: true } });
  const ids = ins.map((i) => i.id);
  await prisma.auditEvent.deleteMany({ where: { orgId, entityId: { in: ids } } });
  await prisma.insight.deleteMany({ where: { orgId, sourceAgent: src } });
  await prisma.event.deleteMany({ where: { orgId, source: src } });
  await prisma.assetRecord.deleteMany({ where: { orgId, name: host } }).catch(() => {});
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) fail("no org in the test DB (seed required)");
  const orgId = org!.id;
  const client = await prisma.client.findFirst({ where: { orgId }, select: { id: true, name: true } });
  if (!client) fail("no client in the test DB (seed required)");
  const clientId = client!.id;
  const host = `${MARK}-host`;
  await removeFixtures(orgId);

  const ingest = (capability: string, payload: unknown, dispatch: DispatchFn) =>
    reconcileAgentEvidenceFindings(orgId, { clientId, host, capability, payload }, { now: NOW, dispatch });

  const alertRows = () => prisma.alert.findMany({ where: { orgId, type: "host_compromise", dedupeKey: { contains: host } } });

  try {
    // ===== a: a FOUND high compromise finding -> ONE host_compromise alert, naming host + capability =====
    {
      const { sent, dispatch } = capturer();
      await ingest("host-malware", { status: "found", infectedCount: 2, infected: ["shell.php: PHP.Webshell-1", "x.php: Trojan"], filesScanned: 100 }, dispatch);
      assert(sent.length === 1, "a: a found host-malware compromise fires exactly one alert");
      assert(sent[0].type === "host_compromise" && sent[0].severity === "high", "a2: the alert is typed host_compromise, high");
      assert(sent[0].title.includes(host) && sent[0].title.includes("host-malware"), "a3: the alert names the host + capability");
      const rows = await alertRows();
      assert(rows.length === 1 && rows[0].dispatchedVia === "test-capture", "a4: the alert is recorded in-app with the dispatched-via channel (always recorded)");
    }
    await removeFixtures(orgId);

    // file-integrity + process-anomaly found -> also fire.
    {
      const { sent, dispatch } = capturer();
      await ingest("file-integrity", { status: "found", modified: ["wp-includes/pluggable.php"], modifiedCount: 1, coreVersion: "6.4.2" }, dispatch);
      assert(sent.length === 1 && sent[0].title.includes("file-integrity"), "a5: a found file-integrity compromise fires a host_compromise alert");
    }
    await removeFixtures(orgId);
    {
      const { sent, dispatch } = capturer();
      await ingest("process-anomaly", { status: "found", webshells: ["evil.php (eval+base64_decode)"], webshellCount: 1, badPorts: [], badProcesses: [] }, dispatch);
      assert(sent.length === 1 && sent[0].title.includes("process-anomaly"), "a6: a found process-anomaly compromise fires a host_compromise alert");
    }
    await removeFixtures(orgId);

    // ===== b: THE HONESTY TEST -- unavailable (low) and stale (medium) NEVER alert =====
    {
      const { sent, dispatch } = capturer();
      await ingest("host-malware", { status: "unavailable", error: "no clamav installed" }, dispatch);
      assert(sent.length === 0, "b: an UNAVAILABLE host-malware finding fires NO alert (couldn't look is never a compromise)");
      assert((await alertRows()).length === 0, "b2: and NO alert row is recorded for the coverage gap");
    }
    await removeFixtures(orgId);
    {
      const { sent, dispatch } = capturer();
      await ingest("host-malware", { status: "stale", ageHours: 30 }, dispatch);
      assert(sent.length === 0, "b3: a STALE (medium) host-malware finding fires NO alert (the honesty gate excludes it)");
    }
    await removeFixtures(orgId);
    {
      const { sent, dispatch } = capturer();
      await ingest("file-integrity", { status: "unavailable", error: "no webroot" }, dispatch);
      assert(sent.length === 0, "b4: an unavailable file-integrity finding fires NO alert");
    }
    await removeFixtures(orgId);

    // ===== c: DE-DUPE -- two ingests of the SAME compromise -> ONE alert, not two =====
    {
      const { sent, dispatch } = capturer();
      const payload = { status: "found", infectedCount: 1, infected: ["m.php: Webshell"], filesScanned: 50 };
      await ingest("host-malware", payload, dispatch);
      await ingest("host-malware", payload, dispatch); // same compromise on the next heartbeat
      assert(sent.length === 1, "c: DE-DUPE -- two ingests of the same (capability, host) compromise dispatch ONE alert, not two");
      assert((await alertRows()).length === 1, "c2: exactly one active alert row exists (no per-heartbeat spam)");
    }
    await removeFixtures(orgId);

    // ===== d: CAPABILITY GATE -- a high finding from a NON-compromise capability fires NO host_compromise =====
    {
      const { sent, dispatch } = capturer();
      // identity-access with a new privileged account is a HIGH finding, but identity-access is NOT one of the
      // three compromise capabilities -> no host_compromise alert (mfa enforced so only the new-admin fires).
      await ingest("identity-access", { status: "found", newPrivileged: 1, mfaEnforcedForPrivileged: true, mfaSupported: true, fim: { state: "ok", changes24h: 0, source: "auditd" } }, dispatch);
      assert(sent.length === 0, "d: a high identity-access finding does NOT fire host_compromise (scoped to file-integrity/host-malware/process-anomaly)");
      assert((await alertRows()).length === 0, "d2: no host_compromise alert row for a non-compromise capability");
    }
    await removeFixtures(orgId);

    // ===== e: NO CONTENTS in the alert payload =====
    {
      const { sent, dispatch } = capturer();
      await ingest("process-anomaly", { status: "found", webshells: ["invoice.php (eval+base64_decode)"], webshellCount: 1, badPorts: ["port 4444 (Metasploit default)"], badProcesses: ["xmrig"] }, dispatch);
      const blob = JSON.stringify(sent[0] ?? {});
      assert(!/\/var\/www|\/home\/|<\?php|base64_decode\(/.test(blob), "e: the alert payload carries no full paths and no file contents (safe finding text only)");
      assert(blob.includes("invoice.php") && blob.includes("process-anomaly"), "e2: it DOES carry the safe basenames + capability (the actionable, non-leaky signal)");
    }

    console.log(`\nHOST-COMPROMISE ALERT (S4) OK: ${passed} checks passed`);
  } finally {
    await removeFixtures(orgId);
    await prisma.$disconnect();
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
