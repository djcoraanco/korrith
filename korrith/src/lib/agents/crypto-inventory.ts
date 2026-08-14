import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { recordEvent } from "@/lib/events";
import { domainReadoutFromTls, QR_BOUNDARY, QR_MIGRATION_TARGETS } from "@/lib/crypto-probe";
import { estateAtRestStatus } from "@/lib/agents/deep-check-readers";
import { pqcDeadlineOverlay, type PqcDeadlineOverlay } from "@/lib/agents/pqc-deadline";

/*
 * crypto-inventory: a Layer 2 capability that produces a comprehensive cryptographic
 * inventory. It is the Layer 2 DEEPENING of the Layer 1 crypto-probe readout, not a
 * replacement: crypto-probe stays the per-domain outside-in handshake readout, and
 * this consolidates the transport, certificate/key, primitive and quantum-exposure
 * picture into one inventory.
 *
 * Separation of concerns (no duplication):
 *   - crypto-probe owns the per-domain quantum-readiness readout; crypto-inventory
 *     never re-raises it per domain.
 *   - vuln-scan owns CVEs; crypto-inventory never raises a CVE.
 *   - site-posture owns the Layer 1 TLS-protocol/chain grade and cert-watch owns
 *     expiry; crypto-inventory shows the TLS version and expiry in the INVENTORY
 *     (informational) but never raises a transport-grade or expiry FINDING. It raises
 *     only cryptographic-PRIMITIVE posture findings those agents do not own:
 *     undersized key, deprecated signature algorithm, missing/unreadable at-rest
 *     encryption, weak password hashing, and a single consolidated classical
 *     (pre-quantum) exposure finding routed to the de-named PQ partner.
 *
 * Profile parity. Sections 1 (transport), 2 (certificates and keys) and 4 (quantum
 * exposure) are OUTSIDE-IN: they read the same recorded TLS transport data
 * crypto-probe reads, scope-aware, so they run LIVE on current client profiles now,
 * not as roadmap. Section 3 (host-internal primitives: session signing, password
 * hashing, at-rest encryption) is host-internal, so it is read live on the estate
 * (this platform is its own first host) and shows the honest roadmap state for a
 * client until that client's host agent connects, at which point the IDENTICAL path
 * lights section 3 up for that client with no rework. Where a host-internal layer
 * cannot be read it is marked unavailable, never clean.
 */

export const CRYPTO_INVENTORY_AGENT = "crypto-inventory";

// Modern floors used only to FLAG a primitive, never to assert a CVE.
const RSA_MIN_BITS = 2048;
const STRONG_HASHES = /^(bcrypt|argon2|scrypt|pbkdf2)$/;

export type TransportRow = { domain: string; tlsVersion: string; cipher: string; keyExchange: string; quantumExposed: boolean };
export type CertRow = { domain: string; keyAlgorithm: string; signatureAlgorithm: string; issuer: string; expiry: string; quantumRelevance: string };

// Pure: the quantum relevance of a certificate's key + signature. An RSA key with an RSA
// signature is DOUBLY pre-quantum (both the key and the signature are classical and fall
// to Shor); an EC key/signature is pre-quantum; "not assessed" stays honest when the cert
// was not readable. Exported for testing.
export function certQuantumRelevance(keyAlgorithm: string, signatureAlgorithm: string): string {
  const k = (keyAlgorithm || "").toLowerCase();
  const s = (signatureAlgorithm || "").toLowerCase();
  const kAssessed = !/not assessed|unknown|^$/.test(k);
  const sAssessed = !/not assessed|unknown|^$/.test(s);
  if (!kAssessed && !sAssessed) return "not assessed (certificate not readable)";
  const rsaKey = /\brsa\b/.test(k);
  const ecKey = /\bec\b|ecdsa|p-?256|p-?384|prime256|secp/.test(k);
  const rsaSig = /rsa/.test(s) && !/ecdsa/.test(s);
  const ecSig = /ecdsa/.test(s);
  if (rsaKey && rsaSig) return "doubly pre-quantum (RSA key and RSA signature, both classical)";
  if ((rsaKey || ecKey) && (rsaSig || ecSig)) return "pre-quantum (classical key and signature)";
  if (rsaKey || ecKey) return sAssessed ? "pre-quantum key" : "pre-quantum key, signature not assessed";
  return "not assessed";
}
export type PrimitiveRow = { name: string; value: string; state: "read" | "unavailable" };
export type CryptoInventoryFinding = { title: string; severity: Severity; recommendation: string };

// The NIST IR 8547 / CNSA 2.0 timeline, and the PKI Consortium PQCMM five-level maturity
// scale. Korrith ASSESSES quantum readiness and documents harvest-now-decrypt-later
// exposure; it does NOT deploy post-quantum cryptography and makes no quantum-resistance
// claim. Remediation routes to the post-quantum partner under SOW and E&O, not a warranty.
export const PQ_TIMELINE = "NIST IR 8547 / CNSA 2.0: RSA-2048 and ECC deprecated by 2030, disallowed by 2035";
// The partner-routing surface (named here, NOT in any persisted finding, which stays
// de-named): Korrith assesses, the partner remediates, under SOW/E&O.
export const PQ_PARTNER = {
  name: "Naoris Protocol",
  terms: "under a Statement of Work (SOW) and E&O (errors and omissions) coverage, not a warranty",
  line: "Korrith assesses quantum readiness and documents the harvest-now-decrypt-later exposure; it does not deploy post-quantum cryptography and makes no quantum-resistance claim. Where remediation is warranted, it routes to the post-quantum partner, who remediates under SOW and E&O. Korrith assesses, the partner remediates; the line is never blurred.",
};

export type QuantumAssetRecord = {
  domain: string;
  keyAlgorithm: string;
  signatureAlgorithm: string;
  classical: boolean;
  maturityLevel: number; // PKI Consortium PQCMM 1 (not started) to 5 (PQ deployed)
  exposureScore: number; // higher = more exposed; ranks the migration roadmap
  rationale: string;
};

// Pure: the PQCMM maturity level of an asset from its key + signature. An outside-in
// classical asset (RSA/EC) is level 1 (initiation, migration not started); a hybrid
// deployment is 3; a fully post-quantum asset is 5.
export function quantumMaturityLevel(keyAlgorithm: string, signatureAlgorithm: string): number {
  const both = `${keyAlgorithm} ${signatureAlgorithm}`.toLowerCase();
  if (/ml-kem|ml-dsa|slh-dsa|kyber|dilithium|sphincs|pqc|fips\s*20[345]/.test(both)) return 5;
  if (/hybrid/.test(both)) return 3;
  return 1; // classical, or not assessed: migration not started
}

// Pure: the quantum-exposure score of an asset (higher = more exposed), ranking the
// migration roadmap. Weighted by key strength (RSA factorable, heaviest), signature
// (classical signatures add), and the timeline proximity is constant across assets so it
// drops out of the relative ranking. An RSA-2048 asset ranks above a TLS1.3 EC asset.
export function quantumExposureScore(keyAlgorithm: string, signatureAlgorithm: string): number {
  const k = (keyAlgorithm || "").toLowerCase();
  const s = (signatureAlgorithm || "").toLowerCase();
  let keyW = 10;
  const rsaM = /rsa\s*(\d+)/.exec(k);
  if (rsaM) keyW = 100 - Math.min(40, Math.max(0, (Number(rsaM[1]) - 2048) / 1024) * 10); // RSA heaviest; a larger modulus is marginally less exposed
  else if (/\bec\b|ecdsa|p-?256|p-?384|prime256|secp/.test(k)) keyW = 60; // EC classical, smaller attack surface than RSA at equal security
  else if (/not assessed|unknown/.test(k)) keyW = 10;
  const sigW = /rsa/.test(s) && !/ecdsa/.test(s) ? 40 : /ecdsa/.test(s) ? 30 : /not assessed/.test(s) ? 5 : 20;
  return Math.round(keyW + sigW);
}

// Pure: build the per-asset quantum-readiness records from the certificate inventory,
// ranked by exposure (the prioritized migration roadmap; break the most-exposed first).
export function quantumReadinessRecords(certificates: CertRow[]): QuantumAssetRecord[] {
  return certificates
    .map((c) => {
      const classical = !/ml-kem|ml-dsa|slh-dsa|kyber|dilithium|sphincs/i.test(`${c.keyAlgorithm} ${c.signatureAlgorithm}`);
      const maturityLevel = quantumMaturityLevel(c.keyAlgorithm, c.signatureAlgorithm);
      const exposureScore = quantumExposureScore(c.keyAlgorithm, c.signatureAlgorithm);
      return {
        domain: c.domain,
        keyAlgorithm: c.keyAlgorithm,
        signatureAlgorithm: c.signatureAlgorithm,
        classical,
        maturityLevel,
        exposureScore,
        rationale: `${c.quantumRelevance}; PQCMM level ${maturityLevel}, exposure ${exposureScore}`,
      };
    })
    .sort((a, b) => b.exposureScore - a.exposureScore || a.domain.localeCompare(b.domain));
}

export type CryptoInventory = {
  scopeLabel: string;
  status: "live" | "available" | "unavailable";
  // Section 1: transport (outside-in, live both profiles).
  transport: TransportRow[];
  // Section 2: certificates and keys (outside-in, live both profiles).
  certificates: CertRow[];
  // Section 3: host-internal primitives. "read" on a host we are on (the estate),
  // "roadmap" for a client until its host agent connects.
  primitives: { state: "read" | "roadmap"; rows: PrimitiveRow[] };
  // Section 4: quantum exposure (outside-in, live both profiles).
  quantum: { classicalDomains: number; totalDomains: number; exposed: boolean; boundary: string; migrationTargets: typeof QR_MIGRATION_TARGETS };
  // Section 4b: the per-asset quantum-readiness record + prioritized migration roadmap
  // (ranked by exposure), the NIST/CNSA timeline, the partner-routing surface, and the PQC
  // regulatory-deadline overlay + live migration clock (a reprioritization/urgency overlay
  // that moves no score or severity; every deadline is a real published, cited date).
  quantumReadiness: { assets: QuantumAssetRecord[]; timeline: string; partner: typeof PQ_PARTNER; deadlineOverlay: PqcDeadlineOverlay };
  findings: CryptoInventoryFinding[];
  assessedDomains: number;
  totalDomains: number;
};

type Json = Record<string, unknown>;
function obj(v: unknown): Json | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : null;
}
function str(v: unknown): string | null {
  return typeof v === "string" && v ? v : null;
}

// Classify a password-hash PREFIX into its algorithm, reading only the scheme marker,
// never the hash material. Pure and exported for the test.
export function hashAlgorithmFromPrefix(prefix: string | null): string {
  if (!prefix) return "unknown";
  if (/^\$2[aby]\$/.test(prefix)) return "bcrypt";
  if (/^\$argon2/.test(prefix)) return "argon2";
  if (/^\$scrypt/.test(prefix) || /^scrypt/.test(prefix)) return "scrypt";
  if (/^\$pbkdf2/i.test(prefix)) return "pbkdf2";
  if (/^\$1\$/.test(prefix)) return "md5-crypt";
  if (/^sha1\$|^\$sha1/i.test(prefix)) return "sha1";
  if (/^md5/i.test(prefix)) return "md5";
  return "unknown";
}

// The host-internal primitives for a target we are ON (the estate is its own first
// host). Reads real signals where they exist and marks the rest unavailable, never
// clean. PII-free: the password hash material is never read, only its scheme marker.
async function estatePrimitives(orgId: string): Promise<PrimitiveRow[]> {
  const rows: PrimitiveRow[] = [];

  // Session/token signing: next-auth JWT sessions, encrypted as a JWE with a
  // symmetric key derived from AUTH_SECRET (AES-GCM). Symmetric, not quantum-exposed.
  // A real, verifiable configuration fact of this platform's auth layer.
  rows.push({ name: "session token signing", value: "next-auth JWT/JWE, symmetric AES-GCM (not quantum-exposed)", state: "read" });

  // Password hashing: read the scheme marker of a real stored hash (never the hash).
  const u = await prisma.user.findFirst({ where: { orgId, passwordHash: { not: null } }, select: { passwordHash: true } });
  if (u?.passwordHash) {
    const algo = hashAlgorithmFromPrefix(u.passwordHash.slice(0, 8));
    rows.push({ name: "password hashing", value: algo, state: "read" });
  } else {
    rows.push({ name: "password hashing", value: "no credential on record to read", state: "unavailable" });
  }

  // At-rest encryption: the containerized app CANNOT read disk/DB at-rest encryption directly, and there
  // is no independent host/storage query here. KORRITH_DB_ATREST_ENCRYPTED / KORRITH_BACKUP_ATREST_ENCRYPTED
  // are operator/deploy-set ASSERTION flags that echo themselves, not a real reading, so an asserted flag
  // is shown as "operator-asserted, not independently verified" and NEVER as a plain "enabled": asserting
  // a clean from a self-echoing flag would be a fabricated clean, the worst failure for this product. An
  // unsupplied signal stays honest-unavailable. Either way the at-rest row is not a verified read, so it
  // never reads clean and the assurance-gap finding below still surfaces.
  const atRest = estateAtRestStatus();
  const atRestRow = (name: string, status: "enabled" | "disabled" | null): PrimitiveRow =>
    status === "enabled"
      ? { name, value: "operator-asserted as enabled, not independently verified (no host/storage reading)", state: "unavailable" }
      : status === "disabled"
        ? { name, value: "operator-asserted as NOT enabled, not independently verified", state: "unavailable" }
        : { name, value: "not verifiable from the application layer (unavailable, not clean)", state: "unavailable" };
  rows.push(atRestRow("database at-rest encryption", atRest.database));
  rows.push(atRestRow("off-box backup at-rest encryption", atRest.backup));

  return rows;
}

// Build the cryptographic inventory for a scope. Sections 1/2/4 are outside-in (the
// scope's own domains, live on both profiles); section 3 is host-internal (estate
// read, client roadmap). Reuses the SAME recorded TLS transport data crypto-probe
// reads, so the two never re-probe or diverge.
export async function cryptoInventoryForScope(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<CryptoInventory> {
  const now = opts.now ?? new Date();
  const scopeLabel = scope.kind === "client" ? scope.clientName : "estate portfolio";
  const sites = await prisma.site.findMany({
    where: { orgId, ...(scope.kind === "client" ? { clientId: scope.clientId } : {}) },
    include: { domain: true },
    orderBy: { createdAt: "asc" },
  });
  const seen = new Set<string>();
  const targets: { siteId: string; domain: string }[] = [];
  for (const s of sites) {
    const name = s.domain?.name?.split(":")[0].trim().toLowerCase();
    if (!name || seen.has(name)) continue;
    seen.add(name);
    targets.push({ siteId: s.id, domain: name });
  }

  const latestBySite = new Map<string, unknown>();
  if (targets.length) {
    const events = await prisma.event.findMany({
      where: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: { in: targets.map((t) => t.siteId) } },
      orderBy: { createdAt: "desc" },
      select: { entityId: true, payload: true },
    });
    for (const e of events) if (!latestBySite.has(e.entityId)) latestBySite.set(e.entityId, e.payload);
  }

  const transport: TransportRow[] = [];
  const certificates: CertRow[] = [];
  let classicalDomains = 0;
  let assessed = 0;

  for (const tgt of targets) {
    const tls = obj(obj(latestBySite.get(tgt.siteId))?.tls) ?? null;
    const readout = domainReadoutFromTls(tgt.domain, tls);
    if (readout.status === "no-signal") continue;
    assessed++;
    const cipher = tls ? str(tls.cipher) : null;
    // Transport (section 1): the negotiated version, cipher and key-exchange family.
    transport.push({
      domain: tgt.domain,
      tlsVersion: readout.tlsVersion.value,
      cipher: cipher ?? "not assessed",
      keyExchange: readout.keyExchange.value,
      quantumExposed: true, // any live classical TLS key exchange is pre-quantum
    });
    classicalDomains++;
    // Certificates and keys (section 2): consolidated per certificate.
    const cert = tls ? obj(tls.cert) : null;
    const validTo = cert ? str(cert.validTo) : null;
    const days = cert && typeof cert.daysRemaining === "number" ? cert.daysRemaining : null;
    certificates.push({
      domain: tgt.domain,
      keyAlgorithm: readout.certificate.value,
      signatureAlgorithm: readout.signatureAlgorithm.value,
      issuer: (cert ? str(cert.issuer) : null) ?? "not assessed",
      expiry: validTo ? `${validTo.slice(0, 10)}${days != null ? ` (${days}d)` : ""}` : "not assessed",
      quantumRelevance: certQuantumRelevance(readout.certificate.value, readout.signatureAlgorithm.value),
    });
  }

  // Section 3: host-internal primitives. Read on the estate (its own first host);
  // roadmap for a client until its host agent connects.
  const primitives: CryptoInventory["primitives"] =
    scope.kind === "estate" ? { state: "read", rows: await estatePrimitives(orgId) } : { state: "roadmap", rows: [] };

  const findings = deriveCryptoFindings(transport, certificates, primitives, { classicalDomains, totalDomains: targets.length });

  // Status: live when there is any outside-in signal or host-internal read; available
  // when nothing is assessable yet. Never "clean" from an unread layer.
  const status: CryptoInventory["status"] = assessed > 0 || primitives.state === "read" ? "live" : "available";

  return {
    scopeLabel,
    status,
    transport,
    certificates,
    primitives,
    quantum: {
      classicalDomains,
      totalDomains: targets.length,
      exposed: classicalDomains > 0,
      boundary: QR_BOUNDARY,
      migrationTargets: QR_MIGRATION_TARGETS,
    },
    quantumReadiness: (() => {
      const assets = quantumReadinessRecords(certificates);
      return { assets, timeline: PQ_TIMELINE, partner: PQ_PARTNER, deadlineOverlay: pqcDeadlineOverlay(assets, now) };
    })(),
    findings,
    assessedDomains: assessed,
    totalDomains: targets.length,
  };
}

// Derive the cryptographic-PRIMITIVE posture findings from the inventory. Pure and
// exported so the discipline (no transport-grade/expiry/CVE duplication, honest
// unavailable, de-named PQ routing) is tested directly.
export function deriveCryptoFindings(
  transport: TransportRow[],
  certificates: CertRow[],
  primitives: CryptoInventory["primitives"],
  quantum: { classicalDomains: number; totalDomains: number }
): CryptoInventoryFinding[] {
  const findings: CryptoInventoryFinding[] = [];

  // Undersized keys (RSA below the modern floor). cert-watch/site-posture do not own
  // key SIZE, so this is crypto-inventory's own primitive finding.
  for (const c of certificates) {
    const m = /^RSA\s+(\d+)/i.exec(c.keyAlgorithm);
    if (m && Number(m[1]) < RSA_MIN_BITS) {
      findings.push({
        title: `Undersized RSA key on ${c.domain} (${m[1]}-bit)`,
        severity: "high",
        recommendation: `The certificate public key on ${c.domain} is RSA ${m[1]}-bit, below the modern ${RSA_MIN_BITS}-bit floor. Reissue with a 2048-bit-or-stronger RSA key or an EC key. This is the consolidated cryptographic-primitive view and complements the Layer 1 transport grade (site-posture). Maps to NIST SP 800-57.`,
      });
    }
  }

  // Deprecated signature algorithms (SHA-1 / MD5). Not owned by another agent.
  for (const c of certificates) {
    if (/sha-?1|md5/i.test(c.signatureAlgorithm)) {
      findings.push({
        title: `Deprecated certificate signature algorithm on ${c.domain} (${c.signatureAlgorithm})`,
        severity: "medium",
        recommendation: `The certificate on ${c.domain} is signed with a deprecated algorithm (${c.signatureAlgorithm}). Reissue with a SHA-256-or-stronger signature. Maps to NIST SP 800-57.`,
      });
    }
  }

  // Section 3 (host-internal) primitive findings, only when section 3 was read.
  if (primitives.state === "read") {
    const hashRow = primitives.rows.find((r) => r.name === "password hashing");
    if (hashRow && hashRow.state === "read" && !STRONG_HASHES.test(hashRow.value)) {
      findings.push({
        title: `Weak password hashing algorithm (${hashRow.value})`,
        severity: "high",
        recommendation: `Stored credentials use ${hashRow.value}, which is not a strong adaptive password hash. Migrate to bcrypt, scrypt or argon2. Maps to NIST SP 800-63B, OWASP password storage.`,
      });
    }
    // At-rest encryption that could not be INDEPENDENTLY verified is an honest assurance gap, never a
    // clean bill and never an assertion that it is missing. An operator-asserted flag is not independent
    // verification, so it surfaces here too (the row stays state "unavailable").
    const atRest = primitives.rows.filter((r) => /at-rest/i.test(r.name) && r.state === "unavailable");
    if (atRest.length) {
      findings.push({
        title: `At-rest encryption status not independently verifiable (${atRest.length} layer${atRest.length === 1 ? "" : "s"})`,
        severity: "low",
        recommendation: `At-rest encryption could not be independently verified from the application layer for ${atRest.map((r) => r.name.replace(/ at-rest encryption/i, "")).join(" and ")} (an operator assertion, where present, is not independent verification), so it is neither independently confirmed present nor clean. Confirm volume and off-box backup encryption at the host and storage layer. Maps to NIST SP 800-53 SC-28.`,
      });
    }
  }

  // A single CONSOLIDATED quantum-exposure finding (not per domain: crypto-probe owns
  // the per-domain readout). Routed to the de-named post-quantum partner.
  if (quantum.classicalDomains > 0) {
    findings.push({
      title: `Classical pre-quantum cryptography in use across ${quantum.classicalDomains} of ${quantum.totalDomains} domain${quantum.totalDomains === 1 ? "" : "s"} (harvest-now-decrypt-later)`,
      severity: "low",
      recommendation: `Every assessed domain negotiates classical (pre-quantum) key establishment (RSA / (EC)DHE) and classical certificate keys, so recorded traffic is exposed to harvest-now-decrypt-later. ${PQ_TIMELINE}. Migration targets: ${QR_MIGRATION_TARGETS.keyEstablishment} for key establishment, ${QR_MIGRATION_TARGETS.signatures} for signatures. Korrith assesses quantum readiness and documents this exposure; it does not deploy post-quantum cryptography and makes no quantum-resistance claim. Remediation routes under SOW and E&O to the post-quantum remediation partner (Korrith assesses; the partner remediates).`,
    });
  }

  return findings;
}

const cleanText = (s: string) => s.replace(/\s*[—–]\s*/g, " - ").replace(/\s{2,}/g, " ").trim();

// The estate run: persists the estate's derived cryptographic-primitive findings as
// estate security findings (entityType "platform"), supersedes the prior set, and
// records a state event. The outside-in inventory is also read on demand per scope by
// the panels and the report (live on both profiles); this run is what feeds the estate
// findings index and approvals.
export async function runCryptoInventory(orgId: string): Promise<CryptoInventory> {
  const inv = await cryptoInventoryForScope(orgId, { kind: "estate" });

  // The event is recorded FIRST so its id is the proof stored on any finding the Layer
  // 2 verification loop resolves this sweep (e.g. an at-rest store now readable).
  const ev = await recordEvent({
    orgId,
    source: CRYPTO_INVENTORY_AGENT,
    type: "crypto-inventory.scanned",
    severity: "info",
    entityType: "platform",
    entityId: orgId,
    payload: {
      status: inv.status,
      transportCount: inv.transport.length,
      certCount: inv.certificates.length,
      classicalDomains: inv.quantum.classicalDomains,
      totalDomains: inv.totalDomains,
      primitives: inv.primitives.rows.map((r) => ({ name: r.name, value: r.value, state: r.state })),
      findingCount: inv.findings.length,
    },
  });

  const inputs: CapabilityFindingInput[] = inv.findings.map((f) => ({
    title: cleanText(f.title).slice(0, 200),
    severity: f.severity,
    recommendation: cleanText(f.recommendation),
  }));

  await reconcileCapabilityFindings(
    orgId,
    { sourceAgent: CRYPTO_INVENTORY_AGENT, entityType: "platform", entityId: orgId },
    { scanRan: inv.status !== "unavailable", findings: inputs, scanEventId: ev.id }
  );

  return inv;
}
