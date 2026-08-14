/*
 * Capability parity test (runs under tsx; uses the DB, no browser, no network).
 *
 * The parity contract: every external / Layer 2 capability in the catalog must be
 * PRESENT on BOTH profiles in (1) the cybersecurity panels and (2) the report
 * model that feeds both renderers. A capability is never silently dropped on a
 * client; where it is host-gated it is shown honestly as roadmap, and a client
 * never carries the estate's finding data. This asserts, against the real seeded
 * DB:
 *   - the report model on BOTH the estate and a client enumerates every catalog
 *     capability id (so both report renderers, which read the model, cover them);
 *   - on a CLIENT the host-gated capabilities read "roadmap" (no live estate
 *     state) while the client-scoped crypto-probe reads live/available;
 *   - both the client and estate cybersecurity panels render the shared
 *     Layer2CoveragePanel, fed by the same coverage builder (a source check, so a
 *     future edit cannot remove the panel from one profile).
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { PrismaClient } from "@prisma/client";

import { buildReportModel } from "@/lib/report/model";
import { capabilityIds } from "@/lib/agents/coverage";

const CAPABILITY_IDS = capabilityIds();

const prisma = new PrismaClient();
const ROOT = process.cwd();
const orgId = "seed-operator-org";
const NORTHWIND_NAME = "Northwind";
const HOST_GATED = ["vuln-scan", "secret-scan", "sbom", "sast", "config-posture", "crowdsec", "backup-verify", "identity-access", "os-patch", "host-malware"];

const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

async function main() {
  const nwClient = await prisma.client.findFirst({ where: { orgId, name: NORTHWIND_NAME } });
  check(!!nwClient, "the seed client Northwind was not found; run the seed");
  if (!nwClient) { for (const p of problems) console.error("  - " + p); process.exit(1); }

  const estate = await buildReportModel(orgId, "Korrith", { kind: "estate" });
  const client = await buildReportModel(orgId, "Korrith", { kind: "client", clientId: nwClient.id, clientName: nwClient.name });

  // 1) Every catalog capability has a coverage entry in the model on BOTH profiles.
  for (const id of CAPABILITY_IDS) {
    check(estate.capabilities.some((c) => c.id === id), `estate report model is missing capability ${id}`);
    check(client.capabilities.some((c) => c.id === id), `client report model is missing capability ${id}`);
  }
  check(estate.capabilities.length === CAPABILITY_IDS.length, `estate capabilities count ${estate.capabilities.length} != catalog ${CAPABILITY_IDS.length}`);
  check(client.capabilities.length === CAPABILITY_IDS.length, `client capabilities count ${client.capabilities.length} != catalog ${CAPABILITY_IDS.length}`);

  // 2) On a CLIENT the host-gated capabilities are roadmap (no estate state leaks);
  //    crypto-probe is client-scoped and reads live or available, never roadmap.
  const clientState = Object.fromEntries(client.capabilities.map((c) => [c.id, c.state]));
  for (const id of HOST_GATED) check(clientState[id] === "roadmap", `client capability ${id} must be roadmap, got ${clientState[id]}`);
  // The outside-in capabilities (crypto-probe and its Layer 2 deepening crypto-inventory)
  // read the client's own domains, so they are live/available on a client, never roadmap.
  for (const id of ["crypto-probe", "crypto-inventory"]) check(["live", "available"].includes(clientState[id]), `client ${id} should be live/available (outside-in), got ${clientState[id]}`);

  // 3) A client capability detail never carries an estate finding count: the
  //    host-gated rows must read the roadmap note, not "N findings on the estate".
  for (const id of HOST_GATED) {
    const detail = client.capabilities.find((c) => c.id === id)?.detail ?? "";
    check(!/on the estate|\bfindings? on\b|components? inventoried|source IP|restore-test/i.test(detail), `client capability ${id} detail leaks estate data: ${detail}`);
  }

  // 4) Both cybersecurity panels render the shared Layer2CoveragePanel, fed by the
  //    same coverage builder, so neither profile can lose the capability section.
  for (const f of ["src/components/cyber/client-cyber.tsx", "src/components/cyber/estate-cyber.tsx"]) {
    const src = readFileSync(join(ROOT, f), "utf8");
    check(/Layer2CoveragePanel/.test(src) && /capabilityCoverageForScope/.test(src), `${f} does not render the Layer2CoveragePanel from capabilityCoverageForScope`);
  }

  if (problems.length) {
    console.error(`CAPABILITY PARITY FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log(`Capability parity OK: all ${CAPABILITY_IDS.length} catalog capabilities are present in the report model on both profiles, the host-gated set reads roadmap on a client (no estate data), crypto-probe is client-scoped live/available, and both cybersecurity panels render the shared coverage panel.`);
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
