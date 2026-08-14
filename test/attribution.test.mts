/*
 * Client attribution test (runs under tsx). Asserts the one shared domain-to-brand
 * resolver maps every estate domain to its brand and resolves a finding's scope to
 * either a real client/brand label or the explicit "Estate (your own infrastructure)"
 * label, and that the SAME attribution lands on every detailed finding in the report
 * model (which the PDF and PPTX read). No fabrication: a client/site finding resolves
 * to its real client name; a platform/estate finding resolves to the estate label.
 */
import { PrismaClient } from "@prisma/client";

import { buildAttributionIndex, attributionFor, ESTATE_LABEL } from "@/lib/attribution";
import { buildReportModel } from "@/lib/report/model";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

async function main() {
  // 1) The pure resolver: an estate domain maps to its brand, regardless of case;
  // an unknown domain falls back to the estate label, never a guessed brand.
  const idx = buildAttributionIndex({
    clients: [{ id: "c1", name: "Granier" }, { id: "c2", name: "Acme" }],
    sites: [
      { id: "s1", clientId: "c1", domain: { name: "granierdominicana.com" } },
      { id: "s2", clientId: "c2", domain: { name: "acme.io" } },
    ],
  });
  check(idx.forDomain("granierdominicana.com").label === "Granier", "the resolver must map granierdominicana.com to Granier");
  check(idx.forDomain("GranierDominicana.com").label === "Granier", "the resolver must be case-insensitive on the domain");
  check(idx.forDomain("acme.io").brand === "Acme" && idx.forDomain("acme.io").kind === "client", "the resolver must map acme.io to the Acme brand");
  check(idx.forDomain("unknown.example").label === ESTATE_LABEL, "an unknown domain falls back to the estate label, never a guessed brand");

  // 2) resolve() by (entityType, entityId): a site finding reads its client's brand,
  // a client finding reads that client, and a platform finding reads the estate label.
  check(idx.resolve("site", "s1").label === "Granier", "a site finding must resolve to its client's brand");
  check(idx.resolve("client", "c2").label === "Acme", "a client finding must resolve to that client");
  check(idx.resolve("platform", "anything").label === ESTATE_LABEL && idx.resolve("platform", "x").kind === "estate", "a platform finding must read the explicit estate label");
  check(attributionFor("platform", null).label === ESTATE_LABEL, "attributionFor estate is the explicit estate label");
  check(attributionFor("site", "Granier").kind === "client", "attributionFor a site with a brand is client-kind");

  // 3) The report model carries the SAME attribution on every detailed finding: a
  // client/site finding to its brand, an estate-scoped security finding to the estate
  // label. The PDF and PPTX both read model.findings, so this is the parity source.
  const org = await prisma.org.create({ data: { name: `Attr Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "Granier", status: "active" } });
  const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: "granierdominicana.com", url: "https://granierdominicana.com", status: "active" } });
  await prisma.domain.create({ data: { orgId, siteId: site.id, name: "granierdominicana.com", verificationStatus: "verified", verificationEvidence: { method: "dns-txt" } } });
  // A client-owned (outside-in) security finding on the client's domain.
  await prisma.insight.create({ data: { orgId, title: "Security headers missing", severity: "high", status: "open", sourceAgent: "site-posture", entityType: "site", entityId: site.id, recommendation: "Add the OWASP secure response headers." } });
  // An estate-scoped (host-internal) security finding (config-posture is a real
  // security finding, estate-only by its platform entityType).
  await prisma.insight.create({ data: { orgId, title: "Insecure container configuration", severity: "medium", status: "open", sourceAgent: "config-posture", entityType: "platform", entityId: orgId, recommendation: "Harden the Dockerfile per the CIS Benchmark." } });

  const model = await buildReportModel(orgId, "Korrith", { kind: "estate" });
  check(model.findings.length >= 2, `the report model must carry both findings, got ${model.findings.length}`);
  for (const f of model.findings) {
    check(Boolean(f.attribution.label), `finding ${f.fid} must carry a non-empty attribution label`);
    check(f.attribution.kind === "client" ? f.attribution.label !== ESTATE_LABEL : f.attribution.label === ESTATE_LABEL, `finding ${f.fid} attribution kind/label must agree`);
  }
  const siteFinding = model.findings.find((f) => f.title === "Security headers missing");
  const estateFinding = model.findings.find((f) => f.title === "Insecure container configuration");
  check(siteFinding?.attribution.label === "Granier" && siteFinding?.attribution.kind === "client", `the client's domain finding must attribute to Granier, got ${JSON.stringify(siteFinding?.attribution)}`);
  check(estateFinding?.attribution.label === ESTATE_LABEL && estateFinding?.attribution.kind === "estate", `the host-internal finding must attribute to the explicit estate label, got ${JSON.stringify(estateFinding?.attribution)}`);

  // 4) A client report attributes its finding to the client too (never a bare domain).
  const clientModel = await buildReportModel(orgId, "Korrith", { kind: "client", clientId: client.id, clientName: "Granier" });
  for (const f of clientModel.findings) check(f.attribution.label === "Granier", `a client report finding must attribute to Granier, got ${f.attribution.label}`);

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`ATTRIBUTION FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("ATTRIBUTION OK: the one shared resolver maps every estate domain to its brand (case-insensitive, estate-label fallback) and resolves a finding's scope to its real client/brand or the explicit estate label; and the report model carries that exact attribution on every detailed finding (client domain to its brand, host-internal to the estate label) on both profiles, the source the PDF and PPTX read.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
