/*
 * secret-scan REDACTION test (dedicated, runs under tsx; no browser, no network).
 *
 * The hard, non-negotiable guarantee: a raw secret is never persisted, rendered or
 * exported. Given a secret-scan finding whose raw match is a known fake secret,
 * this asserts the raw string appears in NONE of:
 *   - the stored finding (the Insight row: title and recommendation),
 *   - the report model (what the on-screen report page and the PDF render from),
 *   - the deck spec (what the PPTX renders from),
 * and that only the MASKED form appears, on the estate. It also re-confirms the
 * client scoping: a client report model and deck carry zero secret findings and no
 * raw secret. The raw values are fed as if gitleaks ran WITHOUT --redact, so this
 * proves OUR ingest-time masking, the defense-in-depth layer. Cleans up its org.
 */
import { PrismaClient } from "@prisma/client";

import { runSecretScan, SECRET_SCAN_AGENT } from "@/lib/agents/secret-scan";
import { buildReportModel } from "@/lib/report/model";
import { buildDeckSpec } from "@/lib/report/pptx";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

// Known fake secrets (not real credentials) carried as raw values in the scanner
// output. The full raw strings must never appear downstream.
const RAW_AWS = "AKIAIOSFODNN7EXAMPLE";
const RAW_PEM_BODY = "MIIEpAIBAAKCAQEA1234567890ABCDEFFAKEKEYBODYZZZ";
const RAW_GENERIC = "sk_live_FAKE000genericlowconfidenceTOKEN";
const RAW_VALUES = [RAW_AWS, RAW_PEM_BODY, RAW_GENERIC, `-----BEGIN RSA PRIVATE KEY-----${RAW_PEM_BODY}`];

const GITLEAKS_FIXTURE = JSON.stringify([
  { RuleID: "aws-access-key", Description: "AWS Access Key", File: "config/old.env", StartLine: 12, Match: `key = ${RAW_AWS}`, Secret: RAW_AWS, Tags: ["AWS"], Entropy: 3.9 },
  { RuleID: "private-key", Description: "Private Key", File: "deploy/key.pem", StartLine: 1, Match: `-----BEGIN RSA PRIVATE KEY-----${RAW_PEM_BODY}`, Secret: `-----BEGIN RSA PRIVATE KEY-----${RAW_PEM_BODY}`, Tags: ["key"], Entropy: 5.9 },
  { RuleID: "generic-api-key", Description: "Generic API Key", File: "src/x.ts", StartLine: 88, Match: `k='${RAW_GENERIC}'`, Secret: RAW_GENERIC, Tags: ["api-key"], Entropy: 4.2 },
]);

function assertNoRaw(label: string, blob: string) {
  for (const raw of RAW_VALUES) {
    if (blob.includes(raw)) problems.push(`${label} leaked a raw secret: ${raw.slice(0, 8)}...`);
  }
}

async function main() {
  const org = await prisma.org.create({ data: { name: `Redaction Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "Redaction Client", status: "active" } });

  // Run with raw secrets in the scanner output (as if --redact were off), so the
  // ingest-time masking is what protects the data.
  const r = await runSecretScan(orgId, { runGitleaks: async () => GITLEAKS_FIXTURE });
  check(r.status === "found" && r.findings.length === 3, `expected 3 found findings, got ${r.findings.length} (${r.status})`);

  // 1) The stored findings carry no raw secret, only the masked form.
  const stored = await prisma.insight.findMany({ where: { orgId, sourceAgent: SECRET_SCAN_AGENT } });
  assertNoRaw("stored finding", JSON.stringify(stored));
  check(stored.some((i) => /AKIA\*{4,}/.test(i.recommendation ?? "")), "the stored finding should carry the masked excerpt AKIA************");

  // 2) The estate report model (page + PDF source) carries the findings with their
  //    controls and the masked excerpt, but no raw secret.
  const estateModel = await buildReportModel(orgId, "Redaction Estate", { kind: "estate" });
  const estateModelBlob = JSON.stringify(estateModel);
  assertNoRaw("estate report model", estateModelBlob);
  check(estateModelBlob.includes("AKIA************"), "the estate report model should carry the masked excerpt");
  check(/secret-scan|aws-access-key|private-key/.test(estateModelBlob), "the estate report model should include the secret findings");

  // 3) The estate deck spec (PPTX source) carries no raw secret.
  const estateDeck = buildDeckSpec(estateModel);
  assertNoRaw("estate deck spec", JSON.stringify(estateDeck));

  // 4) The CLIENT report model and deck carry zero secret findings and no raw
  //    secret (estate-only by construction).
  const clientModel = await buildReportModel(orgId, "Redaction Estate", { kind: "client", clientId: client.id, clientName: "Redaction Client" });
  const clientModelBlob = JSON.stringify(clientModel);
  assertNoRaw("client report model", clientModelBlob);
  check(!/aws-access-key|private-key|generic-api-key/.test(clientModelBlob), "a client report model must not contain any secret finding");
  const clientDeck = buildDeckSpec(clientModel);
  const clientDeckBlob = JSON.stringify(clientDeck);
  assertNoRaw("client deck spec", clientDeckBlob);
  check(!/aws-access-key|private-key|generic-api-key/.test(clientDeckBlob), "a client deck must not contain any secret finding");

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`SECRET-SCAN REDACTION FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Secret-scan redaction OK: the raw secret appears in no stored finding, no report model (page/PDF) and no deck spec (PPTX); only the masked form appears, on the estate; a client carries zero secret findings and no raw secret.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
