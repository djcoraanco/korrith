/*
 * crypto-inventory test (runs under tsx; pure derivation plus a throwaway-org DB run).
 *
 * Asserts the Layer 2 cryptographic inventory's discipline:
 *   - it reads the SAME recorded TLS transport data crypto-probe reads and builds a
 *     consolidated transport + certificate/key inventory, scope-aware;
 *   - it raises cryptographic-PRIMITIVE posture findings only (undersized key,
 *     deprecated signature algorithm, weak hashing, unreadable at-rest, classical
 *     quantum exposure), never a CVE and never a per-domain transport-grade or expiry
 *     finding (site-posture and cert-watch own those);
 *   - the quantum exposure is ONE consolidated finding (not per domain) routed to the
 *     de-named post-quantum partner, never naming it;
 *   - host-internal primitives are read on the estate and roadmap for a client;
 *   - an unreadable at-rest layer is unavailable, never clean;
 *   - the estate run persists estate security findings (entityType platform) and
 *     supersedes on re-assessment.
 * Cleans up the throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import {
  hashAlgorithmFromPrefix,
  deriveCryptoFindings,
  cryptoInventoryForScope,
  runCryptoInventory,
  CRYPTO_INVENTORY_AGENT,
  type CryptoInventory,
} from "@/lib/agents/crypto-inventory";
import { isOperationalFinding } from "@/lib/cyber";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

const FORBIDDEN = /quantum[\s-]?safe|guarantee|certif(y|ied|ication)|fully protected/i;
const CVE = /CVE-\d|GHSA-/i;

function main2Pure() {
  // hashAlgorithmFromPrefix classifies real scheme markers, reading no hash material.
  check(hashAlgorithmFromPrefix("$2b$10$abcdef") === "bcrypt", "bcrypt prefix must classify as bcrypt");
  check(hashAlgorithmFromPrefix("$argon2id$v=19") === "argon2", "argon2 prefix must classify as argon2");
  check(hashAlgorithmFromPrefix("$1$abcd") === "md5-crypt", "md5-crypt prefix must classify as md5-crypt");
  check(hashAlgorithmFromPrefix("md5:abcd") === "md5", "md5 prefix must classify as md5");
  check(hashAlgorithmFromPrefix(null) === "unknown", "a missing prefix classifies as unknown");

  // Weak primitives: undersized RSA + SHA-1 signature + md5 hashing + unreadable
  // at-rest + classical quantum -> the full primitive finding set, no CVE.
  const certsWeak = [{ domain: "weak.example", keyAlgorithm: "RSA 1024", signatureAlgorithm: "sha1WithRSAEncryption", issuer: "Test CA", expiry: "2030-01-01" }];
  const primsWeak: CryptoInventory["primitives"] = {
    state: "read",
    rows: [
      { name: "password hashing", value: "md5", state: "read" },
      { name: "database at-rest encryption", value: "not readable from the application layer", state: "unavailable" },
      { name: "off-box backup at-rest encryption", value: "not readable from the application layer", state: "unavailable" },
    ],
  };
  const weak = deriveCryptoFindings([{ domain: "weak.example", tlsVersion: "TLSv1.2", cipher: "x", keyExchange: "RSA", quantumExposed: true }], certsWeak, primsWeak, { classicalDomains: 1, totalDomains: 1 });
  check(weak.some((f) => /Undersized RSA/i.test(f.title) && f.severity === "high"), "an undersized RSA key must be a high finding");
  check(weak.some((f) => /Deprecated certificate signature/i.test(f.title)), "a SHA-1 signature must be a deprecated-signature finding");
  check(weak.some((f) => /Weak password hashing/i.test(f.title) && f.severity === "high"), "md5 password hashing must be a high finding");
  check(weak.some((f) => /At-rest encryption status not readable/i.test(f.title) && f.severity === "low"), "unreadable at-rest must be an honest low finding, never clean");
  const quantum = weak.filter((f) => /harvest-now-decrypt-later/i.test(f.title));
  check(quantum.length === 1, `the quantum exposure must be ONE consolidated finding, got ${quantum.length}`);
  check(/post-quantum remediation partner/i.test(quantum[0].recommendation) && !/naoris/i.test(quantum[0].recommendation), "the quantum remediation must route to the de-named post-quantum partner, never naming it");
  check(!weak.some((f) => CVE.test(f.title) || CVE.test(f.recommendation)), "crypto-inventory must never raise a CVE (vuln-scan owns those)");
  check(!weak.some((f) => /TLS protocol|chain not trusted|expir/i.test(f.title)), "crypto-inventory must not duplicate the transport-grade or expiry findings (site-posture/cert-watch own those)");
  check(!FORBIDDEN.test(JSON.stringify(weak)), "no quantum-safe / guarantee / certified language may appear in any finding");

  // Strong primitives: bcrypt + modern keys/signatures -> only the consolidated
  // quantum readiness finding, exactly one, even across several classical domains.
  const certsStrong = [
    { domain: "a.example", keyAlgorithm: "RSA 2048", signatureAlgorithm: "sha256WithRSAEncryption", issuer: "CA", expiry: "2030-01-01" },
    { domain: "b.example", keyAlgorithm: "EC P-256", signatureAlgorithm: "ecdsa-with-SHA256", issuer: "CA", expiry: "2030-01-01" },
    { domain: "c.example", keyAlgorithm: "RSA 4096", signatureAlgorithm: "sha384WithRSAEncryption", issuer: "CA", expiry: "2030-01-01" },
  ];
  const primsStrong: CryptoInventory["primitives"] = { state: "read", rows: [{ name: "password hashing", value: "bcrypt", state: "read" }, { name: "database at-rest encryption", value: "x", state: "read" }, { name: "off-box backup at-rest encryption", value: "x", state: "read" }] };
  const strong = deriveCryptoFindings([], certsStrong, primsStrong, { classicalDomains: 3, totalDomains: 3 });
  check(!strong.some((f) => /Undersized|Deprecated certificate|Weak password|At-rest/i.test(f.title)), "strong, readable primitives must raise no primitive findings");
  check(strong.filter((f) => /harvest-now-decrypt-later/i.test(f.title)).length === 1, "three classical domains still yield exactly ONE consolidated quantum finding");

  // Client roadmap primitives: section 3 raises no host-internal finding (not read).
  const roadmap = deriveCryptoFindings([], certsStrong, { state: "roadmap", rows: [] }, { classicalDomains: 3, totalDomains: 3 });
  check(!roadmap.some((f) => /Weak password|At-rest/i.test(f.title)), "a client (roadmap section 3) raises no host-internal primitive finding");
}

async function main() {
  main2Pure();

  const org = await prisma.org.create({ data: { name: `CI Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  try {
    await prisma.user.create({ data: { orgId, email: `owner@throwaway-ci.example`, name: "CI Owner", role: "owner", passwordHash: "$2b$10$" + "a".repeat(53) } });
    const client = await prisma.client.create({ data: { orgId, name: "CI Client", status: "active" } });
    const mkSite = async (domain: string, tls: Record<string, unknown>) => {
      const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: domain, url: `https://${domain}`, status: "active" } });
      await prisma.domain.create({ data: { orgId, siteId: site.id, name: domain, verificationStatus: "verified" } });
      await prisma.event.create({ data: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: site.id, severity: "info", payload: { host: domain, tls } } });
      return site;
    };
    await mkSite("modern.example", { protocol: "TLSv1.3", cipher: "TLS_AES_256_GCM_SHA384", key: { type: "RSA", bits: 2048 }, certSigAlg: "sha256WithRSAEncryption", cert: { issuer: "Modern CA", validTo: "2030-01-01T00:00:00.000Z", daysRemaining: 900 } });
    await mkSite("weak.example", { protocol: "TLSv1.2", cipher: "ECDHE-RSA-AES128-GCM-SHA256", key: { type: "RSA", bits: 1024 }, certSigAlg: "sha1WithRSAEncryption", cert: { issuer: "Weak CA", validTo: "2026-09-01T00:00:00.000Z", daysRemaining: 80 } });

    // Estate readout: consolidated transport + certs from the real TLS events.
    const inv = await cryptoInventoryForScope(orgId, { kind: "estate" });
    check(inv.transport.length === 2 && inv.certificates.length === 2, `the inventory should consolidate both domains, got ${inv.transport.length}/${inv.certificates.length}`);
    check(inv.certificates.some((c) => /RSA 2048/.test(c.keyAlgorithm)) && inv.certificates.some((c) => /RSA 1024/.test(c.keyAlgorithm)), "the cert inventory should read the real key algorithms/sizes");
    check(inv.transport.some((t) => t.tlsVersion === "TLSv1.3") && inv.transport.some((t) => t.tlsVersion === "TLSv1.2"), "the transport inventory should read the real TLS versions");
    check(inv.quantum.exposed && inv.quantum.classicalDomains === 2, "classical TLS on both domains must read as quantum-exposed");
    check(inv.primitives.state === "read" && inv.primitives.rows.some((r) => r.name === "password hashing" && r.value === "bcrypt"), "estate section 3 must read host primitives (bcrypt from the real hash prefix)");
    check(inv.findings.some((f) => /Undersized RSA/i.test(f.title)) && inv.findings.some((f) => /Deprecated certificate signature/i.test(f.title)), "the weak domain must yield undersized-key and deprecated-signature findings");
    check(!inv.findings.some((f) => /Weak password hashing/i.test(f.title)), "bcrypt hashing must raise no weak-hash finding");
    check(!inv.findings.some((f) => CVE.test(f.title)), "no finding may be a CVE");

    // Client readout: outside-in sections live for the client's own domain; section 3
    // is roadmap (host-internal), no host primitive asserted.
    const clientInv = await cryptoInventoryForScope(orgId, { kind: "client", clientId: client.id, clientName: "CI Client" });
    check(clientInv.transport.length === 2 && clientInv.status === "live", "the client's outside-in transport inventory must be live for its own domains");
    check(clientInv.primitives.state === "roadmap" && clientInv.primitives.rows.length === 0, "the client's host-internal primitives section must be roadmap, not asserted");

    // The estate run persists the estate's primitive findings as platform security
    // findings and supersedes on re-run.
    const r1 = await runCryptoInventory(orgId);
    const open1 = await prisma.insight.findMany({ where: { orgId, sourceAgent: CRYPTO_INVENTORY_AGENT, status: { in: ["open", "acknowledged"] } } });
    check(open1.length === r1.findings.length && open1.length > 0, `the run should persist its findings (${open1.length} vs ${r1.findings.length})`);
    check(open1.every((i) => i.entityType === "platform" && !isOperationalFinding(i)), "crypto-inventory findings must be platform-scoped security findings");
    check(!open1.some((i) => /naoris/i.test(`${i.title} ${i.recommendation ?? ""}`)), "no persisted finding may name the remediation partner");
    await runCryptoInventory(orgId);
    const open2 = await prisma.insight.findMany({ where: { orgId, sourceAgent: CRYPTO_INVENTORY_AGENT, status: { in: ["open", "acknowledged"] } } });
    check(open2.length === r1.findings.length, `a re-run must supersede the prior set, not pile up (got ${open2.length})`);
  } finally {
    await prisma.org.delete({ where: { id: orgId } });
  }

  if (problems.length) {
    console.error(`CRYPTO-INVENTORY FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Crypto-inventory OK: consolidates the real recorded TLS transport into a transport + cert/key inventory, raises cryptographic-primitive findings only (no CVE, no transport-grade/expiry duplication), ONE consolidated quantum finding routed to the de-named PQ partner, host primitives read on the estate and roadmap for a client, unreadable at-rest honest (never clean), and the estate run persists platform security findings and supersedes.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
