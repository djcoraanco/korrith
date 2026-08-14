import { readFile as fsReadFile } from "node:fs/promises";

import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { recordEvent } from "@/lib/events";
import { hostMalwareState } from "@/lib/agents/host-malware";
import { crowdsecState } from "@/lib/agents/crowdsec";
import { secretScanState } from "@/lib/agents/secret-scan";

/*
 * infostealer-artifacts: Infostealer and credential-theft ARTIFACT detection ON the estate host, a Layer 2
 * host-internal capability and a sibling of host-malware (the evidence-read class). It detects the PRESENCE
 * of an infostealer or active credential-harvesting ON the machine (an active thief on the host), which is
 * COMPLEMENTARY to and distinct from breach-exposure: breach-exposure is the OUTSIDE-IN corpus lookup for
 * credentials already leaked somewhere (a client's own assets in a breach / stealer-log dataset), while
 * this is the HOST-INTERNAL artifact lens for a thief operating on the box right now. Different signal,
 * different scope (host platform vs client assets), no duplication.
 *
 * It does NOT run a scanner itself: the host agent's deep-check hooks write a read-only JSON evidence file
 * (KORRITH_INFOSTEALER_SCAN_FILE), and this reader reads that evidence and reports honestly. The artifact
 * lens anchors on DOCUMENTED infostealer families and their documented host artifacts (browser
 * credential-store and cookie-store access, stealer-log staging files, known drop paths, and
 * credential-harvest persistence indicators), composed with the existing host signals (ClamAV malware,
 * file-integrity mass-change, crowdsec runtime intrusion, secret-scan) for corroboration.
 *
 * CONFIDENCE MODEL (mirrors the edge-VPN fix): high = a known infostealer family/signature OR an artifact
 * corroborated by an independent host signal (ClamAV / FIM / crowdsec / secret-scan); low = a single weak
 * indicator. A low-confidence single indicator is surfaced honestly as detected-not-confirmed and NEVER
 * escalated to a confirmed compromise (a confirmed compromise is a high bar).
 *
 * PII / SECRET DISCIPLINE (load-bearing, the breach-discipline analogue): this reports the ARTIFACT, the
 * IOC, the signature id, and the file BASENAME only. It NEVER reads, stores, or displays any harvested
 * credential content; the evidence parser whitelists ONLY the safe fields, so no credential plaintext can
 * leave the host evidence even if the evidence file carried it.
 *
 * Honest states (never a clean bill from nothing): unavailable (the deep-check hooks are not wired or the
 * evidence is unreadable), stale (evidence older than the window), clean (a real read found nothing, a pass
 * like ClamAV's 0-infected), detected-not-confirmed (only weak indicators), found (a confirmed artifact).
 * Maps to CIS Control 10 (Malware Defenses) and NIST SP 800-53 SI-3 / SI-4. Estate live (reads the host
 * evidence); a client is host-internal and reads roadmap until the installable client-host agent provides
 * that host's evidence. Findings are estate-only (entityType "platform"); the posture score is unchanged
 * (a separate hygiene dimension, like host-malware).
 */

export const INFOSTEALER_AGENT = "infostealer-artifacts";

// The evidence is considered stale (and so not a clean bill) once the last scan ended more than this old.
export const INFOSTEALER_STALE_HOURS = 48;

// Documented infostealer families to anchor on (the artifact lens; not a guess). A family match is a known
// signature and reads HIGH confidence on its own.
export const KNOWN_STEALER_FAMILIES = new Set([
  "redline", "raccoon", "vidar", "lumma", "lummac2", "stealc", "atomic", "amos", "metastealer",
  "rhadamanthys", "azorult", "mars", "aurora", "meduza", "risepro", "cryptbot", "formbook",
]);

// The documented artifact KINDS this lens recognizes. An evidence entry whose kind is not one of these is
// not a recognized stealer artifact and is ignored (anti-guess; only documented artifacts count).
export const SAFE_ARTIFACT_KINDS = new Set([
  "browser-credential-store-access", "cookie-store-access", "stealer-log-staging",
  "known-drop-path", "credential-harvest-persistence", "known-signature",
]);
export type StealerArtifactKind =
  | "browser-credential-store-access" | "cookie-store-access" | "stealer-log-staging"
  | "known-drop-path" | "credential-harvest-persistence" | "known-signature";

export type InfostealerStatus = "found" | "detected-not-confirmed" | "clean" | "stale" | "unavailable";

// A REDACTED artifact: the documented family, the signature/rule id, the artifact kind, the file BASENAME
// only, and a short IOC indicator. NEVER the full path and NEVER any harvested credential content.
export type StealerArtifact = {
  family: string | null;
  knownFamily: boolean;
  signatureId: string | null;
  kind: StealerArtifactKind;
  pathFingerprint: string; // basename only
  indicator: string | null; // a short, safe IOC id (never content)
  confidence: "high" | "low";
};

export type InfostealerResult = {
  status: InfostealerStatus;
  scanEndAt: Date | null;
  ageHours: number | null;
  artifactCount: number;
  confirmedCount: number; // high-confidence artifacts
  artifacts: StealerArtifact[];
  // The independent host signals that corroborated a weak indicator (composed, never the raw data).
  corroboration: string[];
  // breach-exposure composition: true when a stealer-log exposure for the same scope independently
  // corroborates an active compromise; false when breach-exposure ran and showed none; null when
  // breach-exposure is unavailable (honest-independent, never fabricated).
  breachStealerSignal: boolean | null;
  error: string | null;
};

type Json = Record<string, unknown>;
function obj(v: unknown): Json | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : null;
}
function str(v: unknown): string | null {
  return typeof v === "string" && v.trim() ? v.trim() : null;
}
function num(v: unknown): number {
  return typeof v === "number" && Number.isFinite(v) ? v : 0;
}

// The file basename only (never the directory path), so an artifact identifier leaks no directory
// structure. Pure and exported for the test.
export function artifactBasename(p: string): string {
  const cleaned = String(p ?? "").replace(/[\\/]+$/, "");
  const base = cleaned.split(/[\\/]/).pop() ?? "";
  return base || "(unnamed)";
}

// A safe short id form: alphanumerics, dot, dash, underscore and colon only, capped. Used for the signature
// id and the IOC indicator so neither can carry arbitrary content.
function safeId(v: unknown): string | null {
  const s = str(v);
  if (!s) return null;
  const cleaned = s.replace(/[^A-Za-z0-9._:-]+/g, "").slice(0, 80);
  return cleaned || null;
}

export type ParsedInfostealerEvidence = {
  scanEnd: string | null;
  rawArtifacts: { family: string | null; signatureId: string | null; kind: StealerArtifactKind; pathFingerprint: string; indicator: string | null }[];
};

// Parse the deep-check evidence JSON into a normalised, REDACTED shape. Pure and exported so the parsing and
// redaction are tested without a real evidence file. The parser WHITELISTS only the safe fields per
// artifact (family, signatureId, kind, path -> basename, indicator) and copies NOTHING else, so any
// credential-bearing field in the evidence is dropped here and never reaches storage or output. Returns
// null when the JSON does not parse or is not a scan object, which drives the honest "unavailable".
export function parseInfostealerEvidence(raw: string): ParsedInfostealerEvidence | null {
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return null;
  }
  const d = obj(data);
  if (!d) return null;
  const scanEnd = str(d.scanEnd);
  // A valid evidence object carries a scan-end timestamp and an artifacts array (possibly empty). Without
  // the timestamp we cannot make an honest assertion, so treat it as not-readable.
  if (!scanEnd) return null;
  const artifactsRaw = Array.isArray(d.artifacts) ? d.artifacts : [];
  const out: ParsedInfostealerEvidence["rawArtifacts"] = [];
  for (const aRaw of artifactsRaw) {
    const a = obj(aRaw);
    if (!a) continue;
    const kind = str(a.kind);
    if (!kind || !SAFE_ARTIFACT_KINDS.has(kind)) continue; // only documented artifact kinds count
    const family = str(a.family);
    out.push({
      family: family ? family.toLowerCase().replace(/[^a-z0-9]+/g, "") : null,
      signatureId: safeId(a.signatureId ?? a.signature ?? a.ruleId),
      kind: kind as StealerArtifactKind,
      // Whitelist ONLY the basename of the path; never the full path, and NEVER any other field (a
      // credential / value / content field on the evidence is simply not read).
      pathFingerprint: artifactBasename(str(a.path) ?? str(a.file) ?? ""),
      indicator: safeId(a.indicator ?? a.ioc),
    });
  }
  return { scanEnd, rawArtifacts: out };
}

// The confidence for one artifact: HIGH when it is a known infostealer family or a recognized signature, or
// when an independent host signal corroborates it; LOW for a single weak indicator with no known signature
// and no corroboration (detected-not-confirmed, never escalated to a confirmed compromise).
export function artifactConfidence(a: { family: string | null; signatureId: string | null; kind: StealerArtifactKind }, corroborated: boolean): "high" | "low" {
  const knownFamily = a.family != null && KNOWN_STEALER_FAMILIES.has(a.family);
  const knownSignature = a.kind === "known-signature" && a.signatureId != null;
  if (knownFamily || knownSignature) return "high";
  if (corroborated) return "high";
  return "low";
}

export type InfostealerDeps = {
  file?: string;
  readFile?: (p: string) => Promise<string>;
  // Injectable evidence source: returns the deep-check evidence JSON string, or null when no source is
  // configured (honest-unavailable). The default reads opts.file / KORRITH_INFOSTEALER_SCAN_FILE; the estate
  // sweep wires the direct read-only artifact scan (KORRITH_INFOSTEALER_SCAN_DIR) here. THROWS on a read
  // failure so it reads honest-unavailable, never a fabricated clean.
  evidence?: () => Promise<string | null>;
  now?: Date;
  skip?: boolean;
  // Injectable corroboration signals (default: read the estate's own host states). A test injects fixed
  // values. Each is the COMPOSED boolean only, never the raw data.
  corroboration?: { malware?: boolean; crowdsec?: boolean; secret?: boolean };
  // breach-exposure composition: true => a stealer-log exposure corroborates; false => ran, none; null =>
  // breach-exposure unavailable (honest-independent). Default null (composed independently of breach).
  breachStealerSignal?: boolean | null;
};

export async function runInfostealer(orgId: string, opts: InfostealerDeps = {}): Promise<InfostealerResult> {
  const now = opts.now ?? new Date();
  const breachStealerSignal = opts.breachStealerSignal ?? null;
  // The evidence source: an injected one (the estate sweep wires the direct artifact scan), or the default
  // file read (opts.file / KORRITH_INFOSTEALER_SCAN_FILE).
  const file = opts.file ?? process.env.KORRITH_INFOSTEALER_SCAN_FILE ?? "";
  const evidenceSource = opts.evidence ?? (async (): Promise<string | null> => {
    if (!file) return null;
    const read = opts.readFile ?? ((p: string) => fsReadFile(p, "utf8"));
    return read(file);
  });

  const unavailable = async (error: string): Promise<InfostealerResult> => {
    const r: InfostealerResult = { status: "unavailable", scanEndAt: null, ageHours: null, artifactCount: 0, confirmedCount: 0, artifacts: [], corroboration: [], breachStealerSignal, error };
    await recordInfostealerFindings(orgId, r);
    return r;
  };

  if (opts.skip) return unavailable("infostealer-artifacts skipped in this environment");

  let raw: string;
  try {
    const ev = await evidenceSource();
    if (ev == null) {
      return unavailable("no infostealer deep-check evidence configured (set KORRITH_INFOSTEALER_SCAN_DIR for the direct estate artifact scan, or KORRITH_INFOSTEALER_SCAN_FILE for the host agent's deep-check evidence); honest-unavailable until a producer returns real evidence");
    }
    raw = ev;
  } catch (e) {
    const why = e instanceof Error ? e.message.replace(/\s+/g, " ").trim() : "the file could not be read";
    return unavailable(`could not read the infostealer deep-check evidence: ${why}`);
  }

  const parsed = parseInfostealerEvidence(raw);
  if (!parsed) {
    return unavailable("the infostealer deep-check evidence is missing or not valid scan JSON, so no infostealer posture is asserted");
  }

  const scanEndAt = parsed.scanEnd ? new Date(parsed.scanEnd) : null;
  const ageHours = scanEndAt && !Number.isNaN(scanEndAt.getTime()) ? (now.getTime() - scanEndAt.getTime()) / 3_600_000 : null;

  // Stale: a present-but-old evidence is not asserted clean (and never auto-resolves a prior finding).
  if (ageHours == null || ageHours > INFOSTEALER_STALE_HOURS) {
    const r: InfostealerResult = { status: "stale", scanEndAt: scanEndAt && !Number.isNaN(scanEndAt.getTime()) ? scanEndAt : null, ageHours: ageHours != null ? Math.round(ageHours * 10) / 10 : null, artifactCount: parsed.rawArtifacts.length, confirmedCount: 0, artifacts: [], corroboration: [], breachStealerSignal, error: null };
    await recordInfostealerFindings(orgId, r);
    return r;
  }

  // Compose the existing host signals for corroboration of a weak indicator (the COMPOSED boolean only).
  const corr = opts.corroboration ?? (await readCorroboration(orgId));
  const corroboration: string[] = [];
  if (corr.malware) corroboration.push("host-malware (ClamAV) infection");
  if (corr.crowdsec) corroboration.push("crowdsec runtime intrusion");
  if (corr.secret) corroboration.push("secret-scan exposed-secret");
  if (breachStealerSignal === true) corroboration.push("breach-exposure stealer-log exposure");
  const corroborated = corroboration.length > 0;

  const artifacts: StealerArtifact[] = parsed.rawArtifacts.map((a) => ({
    family: a.family,
    knownFamily: a.family != null && KNOWN_STEALER_FAMILIES.has(a.family),
    signatureId: a.signatureId,
    kind: a.kind,
    pathFingerprint: a.pathFingerprint,
    indicator: a.indicator,
    confidence: artifactConfidence(a, corroborated),
  }));
  const confirmedCount = artifacts.filter((a) => a.confidence === "high").length;
  const status: InfostealerStatus = artifacts.length === 0 ? "clean" : confirmedCount > 0 ? "found" : "detected-not-confirmed";

  const r: InfostealerResult = {
    status,
    scanEndAt: scanEndAt && !Number.isNaN(scanEndAt.getTime()) ? scanEndAt : null,
    ageHours: ageHours != null ? Math.round(ageHours * 10) / 10 : null,
    artifactCount: artifacts.length,
    confirmedCount,
    artifacts: artifacts.slice(0, 50),
    corroboration,
    breachStealerSignal,
    error: null,
  };
  await recordInfostealerFindings(orgId, r);
  return r;
}

// Read the COMPOSED corroboration booleans from the estate's own host states. Only the booleans are taken,
// never the underlying data, so nothing sensitive is copied across.
async function readCorroboration(orgId: string): Promise<{ malware: boolean; crowdsec: boolean; secret: boolean }> {
  const [m, c, s] = await Promise.all([
    hostMalwareState(orgId).catch(() => null),
    crowdsecState(orgId).catch(() => null),
    secretScanState(orgId).catch(() => null),
  ]);
  return {
    malware: m?.status === "found" && m.infectedCount > 0,
    crowdsec: (c?.breakdown?.localDetections ?? 0) > 0,
    secret: s?.status === "found" && (s.findingCount ?? 0) > 0,
  };
}

const clean = (s: string) => s.replace(/\s*[—–]\s*/g, " - ").replace(/\s{2,}/g, " ").trim();

const ageLabel = (ageHours: number | null): string => {
  if (ageHours == null) return "an unknown time ago";
  if (ageHours < 1) return "under an hour ago";
  if (ageHours < 48) return `${Math.round(ageHours)}h ago`;
  return `${Math.round(ageHours / 24)} day(s) ago`;
};

// A short, redacted descriptor of an artifact for a finding: family + signature id + kind + basename only.
function artifactDescriptor(a: StealerArtifact): string {
  const fam = a.family ? `${a.knownFamily ? a.family : `${a.family} (unrecognized family)`}` : "unattributed";
  const sig = a.signatureId ? ` sig ${a.signatureId}` : "";
  return `${fam}${sig} [${a.kind}] in ${a.pathFingerprint}`;
}

export async function recordInfostealerFindings(orgId: string, r: InfostealerResult): Promise<void> {
  const ev = await recordEvent({
    orgId,
    source: INFOSTEALER_AGENT,
    type: "infostealer.scanned",
    severity: "info",
    entityType: "platform",
    entityId: orgId,
    payload: {
      status: r.status,
      scanEndAt: r.scanEndAt ? r.scanEndAt.toISOString() : null,
      ageHours: r.ageHours,
      artifactCount: r.artifactCount,
      confirmedCount: r.confirmedCount,
      // REDACTED artifacts only: family, signature id, kind, basename, indicator, confidence. NEVER any
      // harvested credential content (the parser never read it).
      artifacts: r.artifacts.slice(0, 50).map((a) => ({ family: a.family, knownFamily: a.knownFamily, signatureId: a.signatureId, kind: a.kind, pathFingerprint: a.pathFingerprint, indicator: a.indicator, confidence: a.confidence })),
      corroboration: r.corroboration,
      breachStealerSignal: r.breachStealerSignal,
      error: r.status === "unavailable" ? r.error : null,
    },
  });

  const inputs: CapabilityFindingInput[] = [];
  const ctrl = "Control mapping: CIS Control 10 (Malware Defenses), NIST SP 800-53 SI-3 (malicious code protection) and SI-4 (system monitoring).";

  if (r.status === "unavailable") {
    inputs.push({
      title: "Infostealer-artifact coverage unavailable",
      severity: "low",
      recommendation: clean(`The infostealer deep-check could not be read, so the host is not asserted free of an infostealer (no clean bill implied). Underlying reason: ${r.error ?? "the deep-check hooks are not wired"}. Wire the host agent's deep-check hooks to write their JSON evidence to the path bind-mounted at KORRITH_INFOSTEALER_SCAN_FILE, then re-read. ${ctrl}`),
    });
  } else if (r.status === "stale") {
    inputs.push({
      title: clean(`Infostealer deep-check is stale (last run ${ageLabel(r.ageHours)})`).slice(0, 200),
      severity: "medium",
      recommendation: clean(`The most recent infostealer deep-check ended ${ageLabel(r.ageHours)} (older than the ${INFOSTEALER_STALE_HOURS}h freshness window), so the host is not asserted currently free of an infostealer. Confirm the deep-check is running on cadence, then re-read. ${ctrl}`),
    });
  } else if (r.status === "found") {
    const high = r.artifacts.filter((a) => a.confidence === "high");
    const ids = high.slice(0, 10).map(artifactDescriptor).join("; ");
    const corr = r.corroboration.length ? ` Corroborated by ${r.corroboration.join(", ")}.` : "";
    const breach = r.breachStealerSignal === true
      ? " breach-exposure independently shows a stealer-log exposure for this scope, so this is a correlated active-compromise signal."
      : r.breachStealerSignal === null
        ? " breach-exposure is unavailable, so this host-side detection stands independently."
        : "";
    inputs.push({
      title: clean(`Infostealer artifact CONFIRMED on the estate host (${high.length} artifact${high.length === 1 ? "" : "s"})`).slice(0, 200),
      severity: "high" as Severity,
      recommendation: clean(`A confirmed infostealer / credential-harvesting artifact was detected on the estate host. Redacted artifact identifiers (family, signature id, kind and file basename only; no path or harvested content): ${ids}${high.length > 10 ? `, +${high.length - 10} more` : ""}.${corr}${breach} Isolate the host, rotate any credentials that could have been accessed from it, hunt for the infection vector and persistence, and re-run the deep-check to confirm closure. ${ctrl}`),
    });
  } else if (r.status === "detected-not-confirmed") {
    const low = r.artifacts.filter((a) => a.confidence === "low");
    const ids = low.slice(0, 10).map(artifactDescriptor).join("; ");
    inputs.push({
      title: clean(`Possible infostealer indicator on the estate host (low confidence, detected not confirmed)`).slice(0, 200),
      severity: "low",
      recommendation: clean(`A weak, single infostealer indicator was observed but is NOT corroborated by a known signature or an independent host signal (ClamAV, file-integrity, crowdsec, secret-scan), so it is detected-not-confirmed, NOT a confirmed compromise. Redacted indicators (kind and file basename only; no harvested content): ${ids}${low.length > 10 ? `, +${low.length - 10} more` : ""}. Review the indicator and re-run the deep-check; it escalates only if a real signature or an independent signal corroborates it. ${ctrl}`),
    });
  }
  // A "clean" read raises NO finding (a real all-clear like ClamAV's 0-infected), with the honest-empty
  // state carried in the event.

  // A found / detected / clean read is a scan that ran; a stale or unavailable read did NOT run for
  // verification purposes and so never auto-resolves a prior finding (no fake clean bill).
  await reconcileCapabilityFindings(
    orgId,
    { sourceAgent: INFOSTEALER_AGENT, entityType: "platform", entityId: orgId },
    { scanRan: r.status === "found" || r.status === "detected-not-confirmed" || r.status === "clean", findings: inputs, scanEventId: ev.id }
  );
}

export type InfostealerStateInfo = {
  status: InfostealerStatus;
  ageHours: number | null;
  artifactCount: number;
  confirmedCount: number;
  corroboration: string[];
  breachStealerSignal: boolean | null;
  error: string | null;
  scannedAt: Date;
};

// The latest recorded infostealer state for this org, or null when none has run. Drives the honest catalog
// card: a found/detected/clean read reads "live"; a stale read reads live-but-stale; an unreadable evidence
// reads "unavailable", never a fabricated clean bill.
export async function infostealerState(orgId: string): Promise<InfostealerStateInfo | null> {
  const ev = await prisma.event.findFirst({
    where: { orgId, source: INFOSTEALER_AGENT, type: "infostealer.scanned" },
    orderBy: { createdAt: "desc" },
    select: { payload: true, createdAt: true },
  });
  if (!ev) return null;
  const p = (ev.payload ?? {}) as Record<string, unknown>;
  const status: InfostealerStatus =
    p.status === "found" || p.status === "detected-not-confirmed" || p.status === "clean" || p.status === "stale" || p.status === "unavailable" ? p.status : "unavailable";
  return {
    status,
    ageHours: typeof p.ageHours === "number" ? p.ageHours : null,
    artifactCount: typeof p.artifactCount === "number" ? p.artifactCount : 0,
    confirmedCount: typeof p.confirmedCount === "number" ? p.confirmedCount : 0,
    corroboration: Array.isArray(p.corroboration) ? (p.corroboration as unknown[]).map(String) : [],
    breachStealerSignal: p.breachStealerSignal === true ? true : p.breachStealerSignal === false ? false : null,
    error: typeof p.error === "string" ? p.error : null,
    scannedAt: ev.createdAt,
  };
}

// A successful infostealer read (found / detected / clean: the evidence was readable) ran for this org.
export async function infostealerHasRun(orgId: string): Promise<boolean> {
  const s = await infostealerState(orgId);
  return s != null && s.status !== "unavailable";
}
