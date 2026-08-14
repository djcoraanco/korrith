/*
 * Per-client capability guard (Part B): every capability in the catalog must render a
 * state for EVERY client, current and any added later, with no manual per-client setup.
 * This seeds a BRAND-NEW client (never pre-wired anywhere), runs the scope-generic
 * coverage, and asserts:
 *   - every catalog capability has a coverage entry for the new client (count matches,
 *     no blanks, every state a valid honest state, never a fabricated live read);
 *   - the outside-in capabilities run LIVE against the client's own domains, while the
 *     host-gated capabilities show the honest client-host-agent roadmap state;
 *   - the SAME full set lands in the client's report model (PDF) and deck (PPTX), and
 *     the rendered PDF carries a coverage row for every capability.
 *
 * The guard fails if any future capability is ever added estate-only without a
 * client-side state (a blank/missing client state, or a leaked live estate read).
 */
import { PrismaClient } from "@prisma/client";

import { capabilityCoverageForScope, capabilityIds, type CoverageState } from "@/lib/agents/coverage";
import { buildReportModel } from "@/lib/report/model";
import { buildDeckSpec } from "@/lib/report/pptx";
import { renderReportHtml } from "@/lib/report/html";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

const CATALOG = capabilityIds();
const VALID_STATES: CoverageState[] = ["live", "available", "unavailable", "roadmap", "not-applicable"];
// The host-gated capabilities: gated on the installable client-host agent, so a client
// reads the honest roadmap state (never a fabricated live read of estate-internal data).
const HOST_GATED = ["vuln-scan", "secret-scan", "sbom", "sast", "config-posture", "crowdsec", "backup-verify", "identity-access", "os-patch", "host-malware"];
// The outside-in capabilities: assessed against the CLIENT'S OWN domains, so they run
// live (or ready/not-applicable), never roadmap.
const OUTSIDE_IN = ["crypto-probe", "crypto-inventory", "cms-scan"];

async function main() {
  // A brand-new operator org and a brand-new client, with nothing pre-wired.
  const org = await prisma.org.create({ data: { name: `Cap Guard ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "Brand New Client", status: "active" } });
  // One of the client's OWN domains, with a real outside-in TLS readout, so the
  // outside-in capabilities have something to assess live.
  const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: "newco.example", url: "https://newco.example", status: "active" } });
  await prisma.domain.create({ data: { orgId, siteId: site.id, name: "newco.example", verificationStatus: "verified", verificationEvidence: { method: "dns-txt" } } });
  await prisma.event.create({ data: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: site.id, severity: "info", payload: { host: "newco.example", tls: { protocol: "TLSv1.2", cipher: "ECDHE-RSA-AES128-GCM-SHA256", key: { type: "RSA", bits: 2048 }, certSigAlg: "sha256WithRSAEncryption", cert: { issuer: "CA", validTo: "2030-01-01T00:00:00.000Z", daysRemaining: 900 } } } } });

  const scope = { kind: "client" as const, clientId: client.id, clientName: "Brand New Client" };

  // 1) Coverage: every catalog capability renders a valid, non-blank state for the
  //    brand-new client, with the count matching the catalog (nothing dropped).
  const coverage = await capabilityCoverageForScope(orgId, scope);
  check(coverage.length === CATALOG.length, `the new client must carry all ${CATALOG.length} capabilities, got ${coverage.length}`);
  const byId = new Map(coverage.map((c) => [c.id, c]));
  for (const id of CATALOG) {
    const c = byId.get(id);
    check(c != null, `the new client is missing capability ${id} (a capability added estate-only with no client-side state)`);
    if (!c) continue;
    check(VALID_STATES.includes(c.state), `capability ${id} has a blank/invalid client state: ${c.state}`);
    check(Boolean(c.name), `capability ${id} has no name for the client`);
  }

  // 2) Host-gated capabilities read the honest roadmap state (no fabricated live read,
  //    no leaked estate finding data); outside-in capabilities run live/ready against
  //    the client's own domains (never roadmap).
  for (const id of HOST_GATED) {
    const c = byId.get(id);
    check(c?.state === "roadmap", `host-gated capability ${id} must read roadmap for the client, got ${c?.state}`);
    check(!/on the estate|\bfindings? on\b|components? inventoried|source IP|active decision|restore-test/i.test(c?.detail ?? ""), `host-gated capability ${id} leaks estate data to the client: ${c?.detail}`);
  }
  for (const id of OUTSIDE_IN) {
    const c = byId.get(id);
    check(c != null && c.state !== "roadmap" && VALID_STATES.includes(c!.state), `outside-in capability ${id} must run for the client's own domains (live/ready/etc), got ${c?.state}`);
  }
  // crypto-probe reads the client's OWN transport, so with a real TLS event it is live.
  check(byId.get("crypto-probe")?.state === "live", `crypto-probe must read live against the client's own assessed domain, got ${byId.get("crypto-probe")?.state}`);

  // 3) Future-proofing: with no estate scan on this fresh org, the ONLY way a capability
  //    is non-roadmap for the client is by being a known outside-in capability. A future
  //    capability added estate-only (defaulting to roadmap) passes; one that leaks a live
  //    estate read to the client (non-roadmap, not outside-in) fails here.
  for (const c of coverage) {
    check(c.state === "roadmap" || OUTSIDE_IN.includes(c.id), `capability ${c.id} is non-roadmap (${c.state}) for the client but is not a known outside-in capability: a leaked estate read or an unclassified new capability`);
  }

  // 4) The same full set lands in the client's report model (PDF) and deck (PPTX).
  const model = await buildReportModel(orgId, "Korrith", scope);
  const deck = buildDeckSpec(model);
  for (const id of CATALOG) {
    check(model.capabilities.some((c) => c.id === id), `the client PDF model is missing capability ${id}`);
    check(deck.capabilities.some((c) => c.id === id), `the client PPTX deck is missing capability ${id}`);
  }
  check(model.capabilities.length === CATALOG.length && deck.capabilities.length === CATALOG.length, "the client PDF and PPTX must each carry the full capability set");
  // The PDF model and the deck agree on every capability state (no divergence).
  const modelState = Object.fromEntries(model.capabilities.map((c) => [c.id, c.state]));
  const deckState = Object.fromEntries(deck.capabilities.map((c) => [c.id, c.state]));
  for (const id of CATALOG) check(modelState[id] === deckState[id], `capability ${id} state differs between the client PDF (${modelState[id]}) and PPTX (${deckState[id]})`);

  // 5) The rendered client PDF carries a coverage row for every capability (the section
  //    is present and names each capability).
  const html = renderReportHtml(model);
  check(/data-report-section="capabilities"/.test(html), "the client PDF must render the capability coverage section");
  for (const c of model.capabilities) check(html.includes(c.name), `the client PDF coverage section is missing capability ${c.id} (${c.name})`);

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`CLIENT CAPABILITY GUARD FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log(`Client capability guard OK: a brand-new client automatically carries all ${CATALOG.length} catalog capabilities with honest per-scope states (outside-in live against its own domains, host-gated roadmap, never blank and never a fabricated live read), and the same full set lands in its PDF and PPTX with no divergence. The guard fails if a future capability is ever added estate-only without a client-side state.`);
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
