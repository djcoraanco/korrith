/*
 * crypto-probe (Quantum Readiness) test (runs under tsx; no browser, no network).
 *
 * The readout derives ONLY from real transport fields the TLS check records, with
 * honest "not assessed" fallbacks for sub-signals that were not captured; the
 * status is deterministic (classical TLS is quantum-exposed); the readout is
 * scoped (a client sees only its own domains, never the estate or another client);
 * and no "quantum-safe" or guarantee language appears anywhere. Cleans up its org.
 */
import { PrismaClient } from "@prisma/client";

import {
  domainReadoutFromTls,
  quantumReadinessForScope,
  QR_BOUNDARY,
  QR_STATUS_LINE,
  QR_MIGRATION_TARGETS,
} from "@/lib/crypto-probe";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

const FORBIDDEN = /quantum[\s-]?safe|guarantee|certif(y|ied|ication)|post-quantum (ready|secure)/i;

async function main() {
  // 1) Full transport signal: every field assessed from real data, deterministic
  //    exposed status.
  const full = domainReadoutFromTls("a.example", {
    protocol: "TLSv1.3",
    cipher: "TLS_AES_256_GCM_SHA384",
    key: { type: "EC", bits: 256, curve: "P-256" },
  });
  check(full.status === "exposed", "a domain with TLS signal should read exposed");
  check(full.tlsVersion.value === "TLSv1.3" && full.tlsVersion.assessed, "TLS version should be read from real data");
  check(full.keyExchange.assessed && /ECDHE/.test(full.keyExchange.value) && /classical/i.test(full.keyExchange.value), `key exchange should be the classical captured cipher KX, got ${full.keyExchange.value}`);
  check(full.certificate.assessed && /P-256/.test(full.certificate.value), `cert key should read the real EC curve, got ${full.certificate.value}`);
  check(full.statusLine === QR_STATUS_LINE, "the status line must be the deterministic classical-exposure line");

  // 2) Only protocol captured: key exchange is the deterministic classical class
  //    (a known property, assessed), but cert and signature are honest "not assessed".
  const thin = domainReadoutFromTls("b.example", { protocol: "TLSv1.2" });
  check(thin.status === "exposed", "any TLS protocol signal is enough to document exposure");
  check(thin.keyExchange.assessed && /classical/i.test(thin.keyExchange.value), "classical key exchange is deterministic even without a captured cipher");
  check(!thin.certificate.assessed && /not assessed/i.test(thin.certificate.value), "an uncaptured cert key must read 'not assessed', never a guess");
  check(!thin.signatureAlgorithm.assessed && /not assessed/i.test(thin.signatureAlgorithm.value), "an uncaptured signature alg must read 'not assessed'");

  // 3) No transport signal at all: an honest no-signal readout, nothing assessed.
  const none = domainReadoutFromTls("c.example", null);
  check(none.status === "no-signal", "a domain with no TLS reading is no-signal, not exposed");
  check(!none.tlsVersion.assessed && !none.keyExchange.assessed, "a no-signal domain assesses nothing");

  // 4) No fabricated language anywhere in the deterministic copy.
  check(!FORBIDDEN.test(QR_BOUNDARY), "the honesty boundary must not claim quantum-safe / guarantee / certification");
  check(/remediation partner/i.test(QR_BOUNDARY) && /SOW/.test(QR_BOUNDARY) && /E&O/.test(QR_BOUNDARY), "the boundary should route remediation to a specialized partner under SOW/E&O");
  check(!/naoris/i.test(QR_BOUNDARY), "the boundary must not name the remediation partner");
  check(/ML-KEM/.test(QR_MIGRATION_TARGETS.keyEstablishment), "key-establishment target should be ML-KEM");
  check(/ML-DSA|SLH-DSA/.test(QR_MIGRATION_TARGETS.signatures), "signature target should be ML-DSA / SLH-DSA");
  check(!FORBIDDEN.test(QR_STATUS_LINE), "the status line must not claim quantum-safe");

  // 5) Scope isolation: a client sees only its own domains; the estate sees all.
  const org = await prisma.org.create({ data: { name: `QR Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const a = await prisma.client.create({ data: { orgId, name: "Client A", status: "active" } });
  const b = await prisma.client.create({ data: { orgId, name: "Client B", status: "active" } });
  const mkSite = async (clientId: string, domain: string) => {
    const site = await prisma.site.create({ data: { orgId, clientId, name: domain, url: `https://${domain}`, status: "active" } });
    await prisma.domain.create({ data: { orgId, siteId: site.id, name: domain, verificationStatus: "verified" } });
    await prisma.event.create({ data: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: site.id, severity: "info", payload: { host: domain, tls: { protocol: "TLSv1.3", cipher: "TLS_AES_128_GCM_SHA256", key: { type: "EC", curve: "P-256" } } } } });
    return site;
  };
  await mkSite(a.id, "client-a.example");
  await mkSite(b.id, "client-b.example");

  const estate = await quantumReadinessForScope(orgId, { kind: "estate" });
  check(estate.enough && estate.assessedDomains === 2, `estate should assess both domains, got ${estate.assessedDomains}`);
  const estateDomains = estate.readouts.map((r) => r.domain);
  check(estateDomains.includes("client-a.example") && estateDomains.includes("client-b.example"), "estate QR should include all domains");

  const clientA = await quantumReadinessForScope(orgId, { kind: "client", clientId: a.id, clientName: "Client A" });
  check(clientA.readouts.length === 1 && clientA.readouts[0].domain === "client-a.example", "a client must see only its own domain");
  check(!clientA.readouts.some((r) => r.domain === "client-b.example"), "a client must NEVER see another client's domain");

  // No fabricated language in any rendered field, either profile.
  const blob = JSON.stringify([estate, clientA]);
  check(!FORBIDDEN.test(blob), "no quantum-safe / guarantee / certification language may appear in any readout");

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`CRYPTO-PROBE FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Crypto-probe OK: the readout derives only from real transport fields (honest 'not assessed' fallbacks), the classical-exposure status is deterministic, a client sees only its own domains, and no quantum-safe / guarantee language appears.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
