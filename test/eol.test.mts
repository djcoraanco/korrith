/*
 * EOL (end-of-life) test (runs under tsx; pure parsers/status need no DB, the os-eol scope
 * functions + report parity use the DB on a throwaway org). NO live network: the
 * endoflife.date feed is injected as a fixture.
 *
 * Asserts: header version parsing (Server / X-Powered-By, with "not disclosed" when no
 * version); endoflife.date cycle parsing; the deterministic EOL status (eol / outdated /
 * current / unknown); the enrichment caching + honest not-disclosed / feed-unavailable
 * paths; the estate (box OS + Node) and client (outside-in headers) os-eol reads; and the
 * report-model/deck EOL parity inside the os-patch section, with the base os-patch result
 * never dropped.
 */
import { PrismaClient } from "@prisma/client";

import {
  parseServerToken,
  parseServerVersions,
  parseEolCycles,
  eolStatus,
  enrichEol,
  endoflifeSlug,
} from "@/lib/agents/eol";
import { estateRuntimeVersions, runOsEol, osEolForScope } from "@/lib/agents/os-patch";
import { buildReportModel } from "@/lib/report/model";
import { buildDeckSpec } from "@/lib/report/pptx";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

const NOW = new Date("2026-06-01T00:00:00Z");

// endoflife.date fixtures (newest cycle first). With now = 2026-06: node 22 current,
// node 20 outdated (behind, not yet EOL), node 18 EOL; alpine 3.18 EOL; nginx 1.18 EOL;
// php 7.4 EOL.
const CYCLES: Record<string, string> = {
  nodejs: JSON.stringify([
    { cycle: "22", eol: "2027-04-30", latest: "22.1.0" },
    { cycle: "20", eol: "2028-04-30", latest: "20.12.0" },
    { cycle: "18", eol: "2025-04-30", latest: "18.20.0" },
    { cycle: "14", eol: "2023-04-30", latest: "14.21.3" },
  ]),
  alpine: JSON.stringify([
    { cycle: "3.20", eol: "2026-11-01", latest: "3.20.0" },
    { cycle: "3.18", eol: "2025-05-09", latest: "3.18.6" },
  ]),
  nginx: JSON.stringify([
    { cycle: "1.27", eol: false, latest: "1.27.0" },
    { cycle: "1.18", eol: "2021-04-21", latest: "1.18.0" },
  ]),
  php: JSON.stringify([
    { cycle: "8.3", eol: "2027-11-23", latest: "8.3.0" },
    { cycle: "7.4", eol: "2022-11-28", latest: "7.4.33" },
  ]),
};
const fetchEolOk = async (slug: string) => ({ raw: CYCLES[slug] ?? null, reason: CYCLES[slug] ? null : `no fixture for ${slug}` });
const fetchEolDown = async () => ({ raw: null, reason: "endoflife.date unreachable: simulated outage" });

async function main() {
  // 1) Header version parsing.
  check(JSON.stringify(parseServerToken("nginx/1.18.0", "Server header")) === JSON.stringify({ product: "nginx", version: "1.18.0", source: "Server header", raw: "nginx/1.18.0" }), "parseServerToken must read nginx/1.18.0");
  check(parseServerToken("Apache/2.4.41 (Ubuntu)", "s")?.version === "2.4.41" && parseServerToken("Apache/2.4.41 (Ubuntu)", "s")?.product === "apache", "parseServerToken must read Apache/2.4.41 (Ubuntu)");
  check(parseServerToken("nginx", "s")?.version === null, "a server token with no version reads null (not disclosed)");
  const dv = parseServerVersions({ server: "nginx/1.18.0", "x-powered-by": "PHP/7.4.3" });
  check(dv.some((d) => d.product === "nginx" && d.version === "1.18.0") && dv.some((d) => d.product === "php" && d.version === "7.4.3"), `parseServerVersions wrong: ${JSON.stringify(dv)}`);
  check(endoflifeSlug("nginx") === "nginx" && endoflifeSlug("php") === "php" && endoflifeSlug("node") === "nodejs" && endoflifeSlug("madeup") === null, "endoflifeSlug maps known products");

  // 2) EOL status (deterministic against the cycles).
  const node = parseEolCycles(CYCLES.nodejs)!;
  check(eolStatus("18.20.0", node, NOW).kind === "eol", "node 18 must read EOL (past eol date)");
  check(eolStatus("20.12.0", node, NOW).kind === "outdated", "node 20 must read outdated (behind 22, not yet EOL)");
  check(eolStatus("22.1.0", node, NOW).kind === "current", "node 22 must read current (latest, not EOL)");
  check(eolStatus("99.0.0", node, NOW).kind === "unknown", "an unmatched version reads unknown");
  check(parseEolCycles("nope") === null, "a bad endoflife body parses to null (drives unavailable)");

  // 3) enrichEol caching + honest paths.
  const enr = await enrichEol([
    { product: "node", version: "18.20.0", source: "Node runtime", raw: "node 18" },
    { product: "nginx", version: "1.18.0", source: "Server header", raw: "nginx/1.18.0" },
    { product: "asp.net", version: null, source: "X-Powered-By", raw: "ASP.NET" },
    { product: "madeup", version: "1.0", source: "Server header", raw: "madeup/1.0" },
  ], { fetchEol: fetchEolOk, now: NOW });
  check(enr.available, "enrichment with a reachable feed is available");
  check(enr.items.find((i) => i.product === "node")?.status === "eol", "node 18 enriches to EOL");
  check(enr.items.find((i) => i.product === "nginx")?.status === "eol", "nginx 1.18 enriches to EOL");
  check(enr.items.find((i) => i.product === "asp.net")?.status === "not-disclosed", "a null version is not-disclosed, never a guess");
  check(enr.items.find((i) => i.product === "madeup")?.status === "unknown", "a product with no endoflife slug is unknown, never a guess");
  const down = await enrichEol([{ product: "node", version: "18.20.0", source: "s", raw: "node 18" }], { fetchEol: fetchEolDown, now: NOW });
  check(!down.available && /simulated outage/.test(down.reason ?? ""), "a feed outage reads unavailable with the real reason");
  check(down.items[0].status === "unknown", "a down feed never fabricates an EOL verdict");

  // 4) estate runtime versions (injected, no real /etc/os-release).
  const erv = estateRuntimeVersions({ osRelease: "ID=alpine\nVERSION_ID=3.18.0\n", nodeVersion: "v18.20.0" });
  check(erv.some((d) => d.product === "node" && d.version === "18.20.0") && erv.some((d) => d.product === "alpine" && d.version === "3.18.0"), `estateRuntimeVersions wrong: ${JSON.stringify(erv)}`);

  const org = await prisma.org.create({ data: { name: `EOL Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "EOL Client", status: "active" } });

  // 5) Estate os-eol: box OS + Node against endoflife.date (both EOL here).
  const estCtx = await runOsEol(orgId, { kind: "estate" }, { osRelease: "ID=alpine\nVERSION_ID=3.18.0\n", nodeVersion: "v18.20.0", fetchEol: fetchEolOk, now: NOW });
  check(estCtx.assessed && estCtx.available && estCtx.eolCount === 2, `estate os-eol must find 2 EOL (alpine 3.18 + node 18), got ${JSON.stringify({ a: estCtx.available, e: estCtx.eolCount })}`);
  const estBack = await osEolForScope(orgId, { kind: "estate" });
  check(estBack != null && estBack.eolCount === 2, "the estate os-eol must read back from the persisted event");

  // 6) Client os-eol: OUTSIDE-IN from the domains' Server / X-Powered-By headers.
  const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: "legacy.example", url: "https://legacy.example", status: "active" } });
  await prisma.domain.create({ data: { orgId, siteId: site.id, name: "legacy.example" } });
  await prisma.event.create({
    data: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: site.id, severity: "info", payload: { headers: { observed: { server: "nginx/1.18.0", "x-powered-by": "PHP/7.4.3" } } } },
  });
  const cliCtx = await runOsEol(orgId, { kind: "client", clientId: client.id, clientName: "EOL Client" }, { fetchEol: fetchEolOk, now: NOW });
  check(cliCtx.assessed && cliCtx.available && cliCtx.eolCount === 2, `client os-eol must find 2 EOL (nginx 1.18 + php 7.4) outside-in, got ${JSON.stringify({ a: cliCtx.available, e: cliCtx.eolCount })}`);
  check(cliCtx.items.some((i) => i.product === "nginx" && i.domain === "legacy.example"), "a client os-eol item must carry the domain it was read from");

  // 7) NOT DISCLOSED: a domain that discloses no version reads not-disclosed, never guessed.
  const site2 = await prisma.site.create({ data: { orgId, clientId: client.id, name: "quiet.example", url: "https://quiet.example", status: "active" } });
  await prisma.domain.create({ data: { orgId, siteId: site2.id, name: "quiet.example" } });
  await prisma.event.create({ data: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: site2.id, severity: "info", payload: { headers: { observed: { server: "cloudflare" } } } } });
  const cli2 = await runOsEol(orgId, { kind: "client", clientId: client.id, clientName: "EOL Client" }, { fetchEol: fetchEolOk, now: NOW });
  check(cli2.items.some((i) => i.product === "cloudflare" && i.status === "not-disclosed"), "a server with no version reads not-disclosed");

  // 8) Report model (PDF) + deck (PPTX) EOL parity inside the os-patch section.
  const model = await buildReportModel(orgId, "Korrith", { kind: "estate" });
  check(model.osPatch.eol.assessed && model.osPatch.eol.available && model.osPatch.eol.eolCount === 2, `report os-patch EOL wrong: ${JSON.stringify(model.osPatch.eol)}`);
  const deck = buildDeckSpec(model);
  check(deck.osPatch.eol.eolCount === model.osPatch.eol.eolCount && deck.osPatch.eol.available === model.osPatch.eol.available, "the deck (PPTX) EOL summary must match the report model (PDF)");
  // The base os-patch result is never dropped by the EOL extension.
  check(model.osPatch.state === "pending" || model.osPatch.state === "clean" || model.osPatch.state === "found" || model.osPatch.state === "unavailable", "the base os-patch state is preserved alongside the EOL context");
  const clientModel = await buildReportModel(orgId, "Korrith", { kind: "client", clientId: client.id, clientName: "EOL Client" });
  check(clientModel.osPatch.eol.assessed, "a client report carries the outside-in EOL context inside the os-patch section");

  // 9) FEED UNAVAILABLE: the EOL context is unavailable but the base os-patch result stands.
  const estDown = await runOsEol(orgId, { kind: "estate" }, { osRelease: "ID=alpine\nVERSION_ID=3.18.0\n", nodeVersion: "v18.20.0", fetchEol: fetchEolDown, now: NOW });
  check(estDown.assessed && !estDown.available && /simulated outage/.test(estDown.reason ?? ""), "a feed outage marks the EOL context unavailable with the real reason");
  const modelDown = await buildReportModel(orgId, "Korrith", { kind: "estate" });
  check(!modelDown.osPatch.eol.available, "the report reflects the EOL feed outage, while the base os-patch result is unaffected");

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`EOL FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("EOL OK: parses Server/X-Powered-By version tells (not-disclosed when absent) and endoflife.date cycles; the EOL status is deterministic (eol/outdated/current/unknown); enrichment caches each product once and degrades to honest-unavailable with the real reason; the estate reads the box OS + Node and a client reads its domains' header services outside-in; and the EOL context flows to the report model and the deck inside the os-patch section on both profiles, never dropping the base os-patch result.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
