/*
 * Host-compromise S3 (server side) -- the NET-NEW process-anomaly converter. Proves it mirrors the existing
 * host-agent converter conventions: an honest low-severity "coverage unavailable" finding; high-severity
 * webshell / bad-port / bad-process findings with counts + safe names + a control mapping; [] on clean.
 * Also proves the capability is registered (produces findings, and adding it did not disturb the existing set).
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness (pure): `npx tsx test/process-anomaly-converter.test.mts`.
 */
import { agentEvidenceFindings, capabilityProducesFindings } from "@/lib/agents/host-agent-findings";
import { HOST_AGENT_CAPABILITIES, HOST_AGENT_READERS, capabilityPlainLabel } from "@/lib/agents/host-agent";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const HOST = "web-01";
const conv = (payload: unknown) => agentEvidenceFindings("process-anomaly", payload, HOST);

function main() {
  // ===== 1. REGISTRATION (the capability is wired everywhere) =====
  assert(capabilityProducesFindings("process-anomaly"), "1: process-anomaly is registered in the CONVERTERS map");
  assert((HOST_AGENT_CAPABILITIES as readonly string[]).includes("process-anomaly"), "1b: process-anomaly is in HOST_AGENT_CAPABILITIES (an agent can be granted it)");
  assert(HOST_AGENT_READERS["process-anomaly"] === "universal", "1c: process-anomaly is a universal host-shell reader");
  assert(/webshell/i.test(capabilityPlainLabel("process-anomaly")) && /read-only/i.test(capabilityPlainLabel("process-anomaly")), "1d: it has a plain read-only label for the enroll UI");
  // Adding it did not disturb the existing converter set.
  for (const cap of ["os-patch", "host-malware", "file-integrity", "identity-access"]) {
    assert(capabilityProducesFindings(cap), `1e: the existing converter for ${cap} still produces findings (nothing disturbed)`);
  }

  // ===== 2. UNAVAILABLE -> one honest low-severity coverage finding (convention match) =====
  const un = conv({ status: "unavailable", error: "no /proc" });
  assert(un.length === 1 && un[0].severity === "low", "2: unavailable -> exactly one low-severity finding");
  assert(/coverage unavailable/i.test(un[0].title), "2b: the title reads 'coverage unavailable'");
  assert(/no clean bill is implied/i.test(un[0].recommendation) && /no \/proc/.test(un[0].recommendation), "2c: the recommendation says no-clean-bill + names the real underlying reason");
  assert(/Maps to /.test(un[0].recommendation), "2d: it carries a control mapping (convention)");

  // ===== 3. CLEAN -> [] (no finding, honest no-claim) =====
  assert(conv({ status: "clean" }).length === 0, "3: clean -> no finding");
  assert(conv({ status: "found", webshells: [], badPorts: [], badProcesses: [] }).length === 0, "3b: found status but no actual signals -> no finding (count-driven)");

  // ===== 4. WEBSHELL -> high finding + basenames named =====
  const ws = conv({ status: "found", webshells: ["invoice.php (eval+base64_decode)", "cat.jpg (php-in-non-php-file)"], webshellCount: 2 });
  assert(ws.length === 1 && ws[0].severity === "high", "4: webshells -> one high-severity finding");
  assert(/2 webshell-pattern file/i.test(ws[0].title), "4b: the title carries the count");
  assert(ws[0].recommendation.includes("invoice.php (eval+base64_decode)") && /dropped-backdoor/i.test(ws[0].recommendation), "4c: the recommendation names the basenames + the dropped-backdoor framing");
  assert(/never file contents/i.test(ws[0].recommendation) && /Maps to CIS Control 10 and 13/.test(ws[0].recommendation), "4d: no-contents note + the control mapping");

  // ===== 5. KNOWN-BAD PORT + PROCESS -> high findings =====
  const bp = conv({ status: "found", badPorts: ["port 4444 (Metasploit default)"], badPortCount: 1 });
  assert(bp.length === 1 && bp[0].severity === "high" && /4444/.test(bp[0].title), "5: a known-bad port -> a high finding naming the port");
  const bpr = conv({ status: "found", badProcesses: ["xmrig"], badProcessCount: 1 });
  assert(bpr.length === 1 && bpr[0].severity === "high" && /xmrig/.test(bpr[0].title), "5b: a known-bad process -> a high finding naming the process");
  assert(/never command lines/i.test(bpr[0].recommendation), "5c: the process finding states names-only, never command lines");

  // ===== 6. all three signals at once -> three findings =====
  const all = conv({ status: "found", webshells: ["x.php (eval-of-input)"], badPorts: ["port 6667 (IRC command-and-control)"], badProcesses: ["kinsing"] });
  assert(all.length === 3, "6: webshell + bad-port + bad-process -> three distinct findings");

  console.log(`\nPROCESS-ANOMALY CONVERTER (S3) OK: ${passed} checks passed`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
