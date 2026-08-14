import { createHash } from "node:crypto";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { cryptoInventoryForScope } from "@/lib/agents/crypto-inventory";
import { nearestGeneralDeadline, PQC_DEADLINE_CITATIONS } from "@/lib/agents/pqc-deadline";
import { discoverCryptoAssets, UNWIRED_CRYPTO_SOURCES } from "@/lib/agents/cbom-discovery";

// The ordered crypto-asset sources (inventory + Q2 discovery), for grouped rendering + fleet counts.
export const CRYPTO_ASSET_SOURCES: CryptoAssetSource[] = ["tls", "cert", "host-primitive", "sast", "sca", "secret", "cloud", "config"];

/*
 * Cryptographic Bill of Materials (CBOM) + crypto-agility posture. The crypto analogue of the live
 * SBOM. This FORMALIZES the live crypto inventory (transport, certificates and keys, primitives) into an
 * exportable CycloneDX 1.6 CBOM an auditor or client can consume; it does NOT rebuild the inventory and
 * raises no CVE or transport-grade (those stay owned by vuln-scan / site-posture).
 *
 * THE LINE (load-bearing honesty):
 *   - REAL INVENTORY ONLY: every crypto asset comes from the live inventory; nothing is invented. The
 *     CORRECTED at-rest honesty is carried in: an unreadable primitive (the operator-asserted/unavailable
 *     at-rest layer) is honest-unavailable, NEVER a fabricated CBOM entry asserting a primitive.
 *   - PQC MIGRATION STATUS from the CITED deadlines: each asset maps to classical / deprecated-by-2030 /
 *     disallowed-by-2035 / pqc-target, composing the published NIST IR 8547 / CNSA 2.0 dates already in
 *     the report.
 *   - GROUNDED CRYPTO-AGILITY: the agility measure is grounded in real signals (distinct primitives,
 *     issuers, protocols, centralization), honest-unavailable where no inventory can be read, NEVER a
 *     fabricated agility score.
 *   - SEPARATE DIMENSION, NO SCORE MOVE; client-boundary on the estate roll-up.
 */

function sha256hex(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}
const norm = (d: string) => d.split(":")[0].trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");

export type PqcMigrationStatus = "classical" | "deprecated-by-2030" | "disallowed-by-2035" | "pqc-target";

// Map a crypto algorithm to its NIST PQC migration status from the CITED, published deadlines and the
// real date. A PQC primitive is the migration target; a quantum-vulnerable asymmetric algorithm (Shor:
// RSA / EC / DH) maps to the nearest binding general deadline (deprecated by 2030, then disallowed by
// 2035); a quantum-resistant classical primitive (symmetric / hash) is classical with no asymmetric
// deadline.
export function pqcMigrationStatus(algorithm: string, now: Date = new Date()): PqcMigrationStatus {
  const a = (algorithm || "").toLowerCase();
  if (/ml-kem|ml-dsa|slh-dsa|kyber|dilithium|sphincs|\bpqc\b|fips\s*20[345]/.test(a)) return "pqc-target";
  const quantumVulnerable = /rsa|ecdsa|ecdhe|\becdh\b|\bec\b|\bdh\b|diffie|prime256|secp|p-?256|p-?384/.test(a);
  if (quantumVulnerable) {
    const nearest = nearestGeneralDeadline(now);
    return nearest.id === "nist-8547-disallow" ? "disallowed-by-2035" : "deprecated-by-2030";
  }
  return "classical";
}

export type CbomAssetType = "algorithm" | "certificate" | "protocol";
// Where a crypto asset was DISCOVERED. tls/cert/host-primitive come from the live crypto inventory
// (outside-in TLS + host primitives); the rest come from Q2 discovery composing already-recorded producer
// findings (source, dependencies, config, cloud). The source SET is the credibility signal: an asset seen by
// more producers is better attested, so dedup must MERGE sources, never drop one.
export type CryptoAssetSource = "tls" | "cert" | "host-primitive" | "sast" | "sca" | "secret" | "cloud" | "config";
export type CbomAsset = {
  ref: string;
  name: string;
  assetType: CbomAssetType;
  primitive: string; // CycloneDX algorithm primitive enum (signature / key-agree / pke / hash / ae / ...) or "" for non-algorithm
  algorithm: string; // the human algorithm label
  domain: string | null;
  issuer: string | null;
  protocolVersion: string | null;
  pqcMigrationStatus: PqcMigrationStatus;
  classical: boolean;
  sources: CryptoAssetSource[]; // every producer that discovered this asset (deduped, never dropped)
};

// A crypto asset discovered by Q2 (composing already-recorded producer findings), before it is hashed into a
// CbomAsset ref and classified. Carries exactly one source; buildCbom merges it into the asset's source set.
export type DiscoveredCryptoAsset = {
  name: string;
  assetType: CbomAssetType;
  primitive: string;
  algorithm: string;
  domain: string | null;
  issuer: string | null;
  protocolVersion: string | null;
  source: CryptoAssetSource;
};

export type CryptoAgility = {
  state: "assessed" | "unavailable";
  band: "high" | "moderate" | "low" | null;
  distinctKeyAlgorithms: number;
  distinctIssuers: number;
  distinctProtocols: number;
  assetCount: number;
  rationale: string;
};

export type Cbom = {
  scopeLabel: string;
  assets: CbomAsset[];
  unavailable: { name: string; reason: string }[]; // primitives that could not be read (honest, never a fabricated asset)
  byStatus: Record<PqcMigrationStatus, number>;
  bySource: Record<CryptoAssetSource, number>; // how many assets each producer discovered (an asset with two sources counts under both)
  classicalCount: number; // pre-quantum debt: assets still quantum-vulnerable
  agility: CryptoAgility;
  cyclonedx: Record<string, unknown>; // the exportable CycloneDX 1.6 CBOM document
  empty: boolean;
};

const cycloneDxPrimitive = (assetType: CbomAssetType, role: "key-exchange" | "cert-key" | "signature" | "hash" | "ae" | "protocol"): string =>
  assetType === "protocol" ? "" : role === "key-exchange" ? "key-agree" : role === "signature" ? "signature" : role === "cert-key" ? "pke" : role === "hash" ? "hash" : "ae";

// Build the CBOM for a scope from the live crypto inventory. Read-only; moves no score.
export async function buildCbom(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<Cbom> {
  const now = opts.now ?? new Date();
  const scopeLabel = scope.kind === "client" ? scope.clientName : "estate";
  const inv = await cryptoInventoryForScope(orgId, scope, { now });

  const assets: CbomAsset[] = [];
  const byRef = new Map<string, CbomAsset>();
  // DEDUP THAT MERGES SOURCES: the same crypto asset arriving from two producers (e.g. TLS + SAST) collapses
  // to ONE asset that CARRIES BOTH sources. A repeat never drops the source; it adds it to the set (the source
  // set is the credibility signal). New refs append; a seen ref merges the source into the existing asset.
  const push = (a: Omit<CbomAsset, "ref" | "classical" | "pqcMigrationStatus" | "sources">, source: CryptoAssetSource) => {
    const status = pqcMigrationStatus(a.algorithm, now);
    const ref = `crypto:${a.assetType}:${sha256hex(`${a.assetType}|${a.algorithm}|${a.domain ?? ""}|${a.issuer ?? ""}|${a.protocolVersion ?? ""}`).slice(0, 16)}`;
    const existing = byRef.get(ref);
    if (existing) {
      if (!existing.sources.includes(source)) existing.sources.push(source);
      return;
    }
    const asset: CbomAsset = { ...a, ref, pqcMigrationStatus: status, classical: status !== "pqc-target" && status !== "classical", sources: [source] };
    byRef.set(ref, asset);
    assets.push(asset);
  };

  // Certificates: a certificate asset + its key algorithm + its signature algorithm.
  for (const c of inv.certificates) {
    const d = norm(c.domain);
    push({ name: `certificate for ${d}`, assetType: "certificate", primitive: "", algorithm: `${c.keyAlgorithm} / ${c.signatureAlgorithm}`, domain: d, issuer: c.issuer || null, protocolVersion: null }, "cert");
    if (c.keyAlgorithm && !/not assessed/i.test(c.keyAlgorithm)) push({ name: `certificate key ${c.keyAlgorithm}`, assetType: "algorithm", primitive: cycloneDxPrimitive("algorithm", "cert-key"), algorithm: c.keyAlgorithm, domain: d, issuer: null, protocolVersion: null }, "cert");
    if (c.signatureAlgorithm && !/not assessed/i.test(c.signatureAlgorithm)) push({ name: `certificate signature ${c.signatureAlgorithm}`, assetType: "algorithm", primitive: cycloneDxPrimitive("algorithm", "signature"), algorithm: c.signatureAlgorithm, domain: d, issuer: null, protocolVersion: null }, "cert");
  }
  // Transport: a protocol asset + its key-exchange algorithm.
  for (const t of inv.transport) {
    const d = norm(t.domain);
    if (t.tlsVersion && !/not assessed/i.test(t.tlsVersion)) push({ name: `${t.tlsVersion} on ${d}`, assetType: "protocol", primitive: "", algorithm: t.tlsVersion, domain: d, issuer: null, protocolVersion: t.tlsVersion }, "tls");
    if (t.keyExchange && !/not assessed/i.test(t.keyExchange)) push({ name: `key exchange ${t.keyExchange}`, assetType: "algorithm", primitive: cycloneDxPrimitive("algorithm", "key-exchange"), algorithm: t.keyExchange, domain: d, issuer: null, protocolVersion: null }, "tls");
  }
  // Primitives that were READ become algorithm assets; an unreadable primitive is honest-unavailable.
  const unavailable: { name: string; reason: string }[] = [];
  for (const p of inv.primitives.rows) {
    if (p.state === "unavailable") { unavailable.push({ name: p.name, reason: p.value }); continue; }
    const role = /hash/i.test(p.name) ? "hash" : "ae";
    push({ name: `${p.name}: ${p.value}`, assetType: "algorithm", primitive: cycloneDxPrimitive("algorithm", role), algorithm: p.value, domain: null, issuer: null, protocolVersion: null }, "host-primitive");
  }

  // Q2 -- CBOM discovery BEYOND TLS: compose the already-recorded producer findings (SAST / SCA / secret-scan /
  // cloud / config) into the SAME CBOM, deduped so a source-and-TLS overlap merges into one asset carrying both
  // sources. Unwired sources (host-agent crypto readers, cloud KMS) emit explicit honest-unavailable rows --
  // a CBOM that cannot see a source SAYS SO, never a fabricated clean or a silent omission.
  const discovered = await discoverCryptoAssets(orgId, scope, { now });
  for (const a of discovered.assets) push({ name: a.name, assetType: a.assetType, primitive: a.primitive, algorithm: a.algorithm, domain: a.domain, issuer: a.issuer, protocolVersion: a.protocolVersion }, a.source);
  for (const u of discovered.unavailable) unavailable.push(u);

  const byStatus: Record<PqcMigrationStatus, number> = { classical: 0, "deprecated-by-2030": 0, "disallowed-by-2035": 0, "pqc-target": 0 };
  for (const a of assets) byStatus[a.pqcMigrationStatus] += 1;
  // Assets per producer source (an asset attested by two sources counts under BOTH -- the source set is the
  // credibility signal, never collapsed).
  const bySource = Object.fromEntries(CRYPTO_ASSET_SOURCES.map((s) => [s, 0])) as Record<CryptoAssetSource, number>;
  for (const a of assets) for (const s of a.sources) bySource[s] += 1;
  const classicalCount = assets.filter((a) => a.classical).length;

  return {
    scopeLabel,
    assets,
    unavailable,
    byStatus,
    bySource,
    classicalCount,
    agility: cryptoAgility(assets),
    cyclonedx: cbomCycloneDx(orgId, scope, scopeLabel, assets, now),
    empty: assets.length === 0,
  };
}

// The crypto-agility measure, grounded in real signals: how centralized the crypto is (distinct key
// algorithms, distinct issuers, distinct protocols). Fewer distinct primitives over more assets means a
// swap is more centralized and so more agile. Honest-unavailable when no inventory can be read; never a
// fabricated agility score.
export function cryptoAgility(assets: CbomAsset[]): CryptoAgility {
  const algos = assets.filter((a) => a.assetType === "algorithm");
  if (assets.length === 0) return { state: "unavailable", band: null, distinctKeyAlgorithms: 0, distinctIssuers: 0, distinctProtocols: 0, assetCount: 0, rationale: "no crypto inventory could be read for this scope; crypto agility is honest-unavailable (never a fabricated agility score)" };
  const distinctKeyAlgorithms = new Set(algos.map((a) => a.algorithm.toLowerCase())).size;
  const distinctIssuers = new Set(assets.map((a) => a.issuer).filter((x): x is string => !!x).map((x) => x.toLowerCase())).size;
  const distinctProtocols = new Set(assets.filter((a) => a.assetType === "protocol").map((a) => a.algorithm.toLowerCase())).size;
  // A grounded qualitative band from the spread (not a fabricated numeric score): few distinct
  // primitives and issuers means crypto is centralized and a swap is more agile.
  const spread = distinctKeyAlgorithms + distinctIssuers;
  const band: CryptoAgility["band"] = spread <= 3 ? "high" : spread <= 6 ? "moderate" : "low";
  return { state: "assessed", band, distinctKeyAlgorithms, distinctIssuers, distinctProtocols, assetCount: assets.length, rationale: `${distinctKeyAlgorithms} distinct key algorithm(s), ${distinctIssuers} distinct issuer(s) and ${distinctProtocols} distinct protocol(s) across ${assets.length} crypto asset(s); a more centralized crypto estate (fewer distinct primitives and issuers) is more agile to migrate` };
}

// Q3a -- CRYPTO-AGILITY INDEX. Deepen the qualitative band above into an INDEX: the EXISTING band (unchanged)
// PLUS grounded sub-signals derived from the CBOM's SAST/secret-sourced assets (hardcoded crypto call-sites;
// whether crypto looks abstracted behind a provider) PLUS EXPLICIT honest-unavailable factors for which NO
// signal exists (a central crypto-policy engine; HSM/key-store PQC capability). It composes the SAME assets
// buildCbom already has -- it does NOT change cryptoAgility() or the Cbom shape -- and it invents no numeric
// score. Honest-unavailable at 0 assets and for every uninventoried factor, never a fabricated value.
export type AgilityFactorState = "grounded" | "unavailable";
export type AgilityFactor = { key: string; label: string; state: AgilityFactorState; value: string | number | null; detail: string };
export type CryptoAgilityIndex = {
  state: "assessed" | "unavailable";
  band: CryptoAgility["band"]; // the existing qualitative band, carried verbatim (unchanged)
  agility: CryptoAgility; // the existing measure, carried verbatim
  factors: AgilityFactor[]; // grounded sub-signals + explicit honest-unavailable factors
  groundedCount: number;
  unavailableCount: number;
};

// The two factors for which NO producer signal exists today -- ALWAYS explicit honest-unavailable, never
// fabricated. Shared by the empty and the assessed path so both are honest about the same missing signals.
const AGILITY_UNAVAILABLE_FACTORS: AgilityFactor[] = [
  { key: "central-policy-engine", label: "central crypto-policy engine", state: "unavailable", value: null, detail: "no producer records a central crypto-policy engine; honest-unavailable, never a fabricated value" },
  { key: "hsm-pqc-capable", label: "HSM / key store PQC-capable", state: "unavailable", value: null, detail: "no producer records HSM / key-store PQC capability; honest-unavailable, never a fabricated value" },
];

export function cryptoAgilityIndex(assets: CbomAsset[]): CryptoAgilityIndex {
  const agility = cryptoAgility(assets);
  if (assets.length === 0) {
    const factors: AgilityFactor[] = [
      { key: "hardcoded-call-sites", label: "hardcoded crypto call-sites", state: "unavailable", value: null, detail: "no crypto inventory could be read for this scope; hardcoded call-sites are honest-unavailable, never a fabricated zero" },
      { key: "crypto-abstraction", label: "crypto abstracted behind a provider", state: "unavailable", value: null, detail: "no source-level crypto signal; abstraction is honest-unavailable" },
      ...AGILITY_UNAVAILABLE_FACTORS,
    ];
    return { state: "unavailable", band: null, agility, factors, groundedCount: 0, unavailableCount: factors.length };
  }
  // Grounded from the CBOM's SAST/secret-sourced assets: a source-level crypto call-site or hardcoded key.
  const callSiteAssets = assets.filter((a) => a.sources.includes("sast") || a.sources.includes("secret"));
  const callSiteCount = callSiteAssets.length;
  const distinctCallSiteAlgos = new Set(callSiteAssets.map((a) => a.algorithm.toLowerCase())).size;
  const factors: AgilityFactor[] = [
    { key: "hardcoded-call-sites", label: "hardcoded crypto call-sites", state: "grounded", value: callSiteCount, detail: `${callSiteCount} crypto call-site(s) / hardcoded key finding(s) from SAST/secret-scan; fewer and more centralized is more agile to migrate` },
    // Abstraction is grounded ONLY when SAST/secret gave a source-level signal. 0 call-sites is NOT proof of
    // abstraction (it can equally mean no source scan reached the crypto), so with no signal it stays unavailable.
    callSiteCount > 0
      ? { key: "crypto-abstraction", label: "crypto abstracted behind a provider", state: "grounded", value: distinctCallSiteAlgos <= 1 ? "abstracted" : "scattered", detail: `${distinctCallSiteAlgos} distinct crypto primitive(s) across the recorded call-sites; a single module reads abstracted, many reads scattered` }
      : { key: "crypto-abstraction", label: "crypto abstracted behind a provider", state: "unavailable", value: null, detail: "no source-level crypto call-site was recorded, so abstraction cannot be asserted (0 call-sites is not proof of abstraction); honest-unavailable" },
    ...AGILITY_UNAVAILABLE_FACTORS,
  ];
  return { state: "assessed", band: agility.band, agility, factors, groundedCount: factors.filter((f) => f.state === "grounded").length, unavailableCount: factors.filter((f) => f.state === "unavailable").length };
}

// Synthesize a deterministic CycloneDX serial number (urn:uuid) from the scope and date (no random).
function serialNumber(orgId: string, scope: ActiveScope, now: Date): string {
  const h = sha256hex(`${orgId}|${scope.kind === "client" ? scope.clientId : "estate"}|${now.toISOString().slice(0, 10)}`);
  return `urn:uuid:${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

// Build the exportable CycloneDX 1.6 CBOM document (cryptographic-asset components), the crypto analogue
// of the SBOM's CycloneDX export.
export function cbomCycloneDx(orgId: string, scope: ActiveScope, scopeLabel: string, assets: CbomAsset[], now: Date): Record<string, unknown> {
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: serialNumber(orgId, scope, now),
    version: 1,
    metadata: {
      timestamp: now.toISOString(),
      component: { type: "application", name: `${scopeLabel} cryptographic inventory`, "bom-ref": "korrith:cbom-root" },
      properties: [{ name: "korrith:cbom", value: "Cryptographic Bill of Materials formalized from the live crypto inventory; an assessment, not a CVE or transport-grade duplicate." }],
    },
    components: assets.map((a) => ({
      type: "cryptographic-asset",
      "bom-ref": a.ref,
      name: a.name,
      cryptoProperties: {
        assetType: a.assetType,
        ...(a.assetType === "algorithm" ? { algorithmProperties: { primitive: a.primitive, executionEnvironment: "software-plain-ram", ...(a.classical ? { nistQuantumSecurityLevel: 0 } : {}) } } : {}),
        ...(a.assetType === "certificate" ? { certificateProperties: { subjectName: a.domain, issuerName: a.issuer } } : {}),
        ...(a.assetType === "protocol" ? { protocolProperties: { type: "tls", version: a.protocolVersion } } : {}),
      },
      properties: [
        { name: "korrith:pqcMigrationStatus", value: a.pqcMigrationStatus },
        { name: "korrith:sources", value: a.sources.join(", ") }, // the producer source set that discovered this asset (the credibility signal)
      ],
    })),
  };
}

export type CbomFleet = {
  clientCount: number;
  clientsWithDebt: number;
  totalClassicalAssets: number;
  byBucket: Record<string, number>;
  bySource: Record<CryptoAssetSource, number>; // fleet-wide asset counts per source, COUNTS ONLY (no client detail)
  unavailableSources: { name: string; reason: string }[]; // the not-read sources, fleet-wide (host-agent crypto, KMS)
  citations: typeof PQC_DEADLINE_CITATIONS;
};

// The estate fleet CBOM roll-up and cross-client crypto-debt ranking: how many clients carry pre-quantum
// crypto debt and the distribution, plus per-source asset counts, COUNTS ONLY. It leaks no single client's
// crypto detail (no domain, algorithm, issuer, or client id). Read-only; moves no score.
export async function cbomFleet(orgId: string, opts: { now?: Date } = {}): Promise<CbomFleet> {
  const now = opts.now ?? new Date();
  const clients = await prisma.client.findMany({ where: { orgId, status: "active" }, select: { id: true, name: true } });
  const byBucket: Record<string, number> = { "0": 0, "1-10": 0, "11+": 0 };
  const bySource = Object.fromEntries(CRYPTO_ASSET_SOURCES.map((s) => [s, 0])) as Record<CryptoAssetSource, number>;
  let clientsWithDebt = 0;
  let totalClassicalAssets = 0;
  for (const c of clients) {
    const cbom = await buildCbom(orgId, { kind: "client", clientId: c.id, clientName: c.name }, { now });
    const debt = cbom.classicalCount;
    totalClassicalAssets += debt;
    if (debt > 0) clientsWithDebt++;
    const bucket = debt === 0 ? "0" : debt <= 10 ? "1-10" : "11+";
    byBucket[bucket] += 1;
    for (const s of CRYPTO_ASSET_SOURCES) bySource[s] += cbom.bySource[s]; // counts only; no per-client detail crosses
  }
  return { clientCount: clients.length, clientsWithDebt, totalClassicalAssets, byBucket, bySource, unavailableSources: [...UNWIRED_CRYPTO_SOURCES], citations: PQC_DEADLINE_CITATIONS };
}
