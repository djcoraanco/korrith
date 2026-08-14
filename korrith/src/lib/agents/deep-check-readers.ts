import { readdir as fsReaddir, readFile as fsReadFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import path from "node:path";

import { KNOWN_STEALER_FAMILIES } from "@/lib/agents/infostealer-artifacts";

/*
 * Deep-check evidence PRODUCERS (enablement, owned-first / estate-direct). These are the real estate-host
 * readers that light up the four built-but-honest-unavailable Layer 2 capabilities the same way ClamAV /
 * crowdsec / os-patch are already live on the estate: a containerized, READ-ONLY read of a genuinely
 * reachable host signal, config-gated, that flips honest-unavailable to a real state ONLY on real evidence
 * and stays honest-unavailable (never a fabricated clean) when the signal cannot be reached.
 *
 * READ-ONLY (load-bearing): every reader here only READS (readdir / readFile / stat / a metadata read). No
 * function in this module has any write, create, update, delete, or mutate path. SECRET-NEVER-READ: the
 * infostealer reader matches on FILENAMES via readdir and NEVER reads a credential store's content; the
 * FIM reader reads bytes only to compute a hash and keeps only the hash + path, never content. PII-
 * MINIMIZATION: the identity deep reader keeps role/count/metadata only, never a name, email or token value.
 *
 * Config-gated: each is enabled only when its read-only source is configured at the deploy boundary (an
 * env var pointing at a read-only mount / evidence). Unconfigured reads honest-unavailable, exactly like the
 * optional data feeds. What the containerized estate can genuinely read (a mounted filesystem path) lights
 * up now; what needs deeper host access stays honest-unavailable for an enrolled agent.
 */

// ---- (1) Infostealer artifact source: scan a read-only path for known stealer artifacts by FILENAME ----
// Never reads a credential store's content: it walks directory ENTRIES (names) only.

// Documented browser credential / cookie store filenames (the ACCESS marker is the presence of the store
// file under an unexpected path; the content is NEVER read). Anchored on real store filenames.
const CRED_STORE_FILE = /^(Login Data|logins\.json|key4\.db|cert9\.db|signons\.sqlite|Web Data)$/i;
const COOKIE_STORE_FILE = /^(Cookies|cookies\.sqlite)$/i;
// Documented stealer-log staging filenames and persistence markers.
const STEALER_LOG_STAGING = /(^|[._-])(passwords|autofill|autofills|system_info|InformationLog|UserInformation|grabber|stealer)([._-]|\.txt$|$)/i;
const PERSISTENCE_FILE = /\.(lnk)$|(^|[._-])(startup|runonce|persist)[._-].*\.(bat|vbs|ps1|cmd)$/i;
const FAMILY_IN_NAME = new RegExp(`\\b(${[...KNOWN_STEALER_FAMILIES].join("|")})\\b`, "i");

export type ReaddirEntry = { name: string; isDirectory: boolean };
export type InfostealerScanDeps = {
  // Injectable directory reader (the test injects a fixture tree); the default reads the real filesystem
  // read-only. It returns ENTRIES (names + isDirectory) only, NEVER file content.
  readdir?: (dir: string) => Promise<ReaddirEntry[]>;
  now?: Date;
  maxEntries?: number;
};

// Scan a directory tree read-only and emit the infostealer evidence JSON (the shape runInfostealer parses).
// Matches known stealer artifacts by FILENAME / drop-path only; a known family in the path is a high-
// confidence signature, a bare credential-store file is a low-confidence access marker (detected-not-
// confirmed unless corroborated). Returns null when the path cannot be read (honest-unavailable). NEVER
// reads a file's content, so no credential plaintext can be read.
export async function scanInfostealerArtifacts(dir: string, deps: InfostealerScanDeps = {}): Promise<string | null> {
  const readdir = deps.readdir ?? (async (d: string) => (await fsReaddir(d, { withFileTypes: true })).map((e) => ({ name: e.name, isDirectory: e.isDirectory() })));
  const now = deps.now ?? new Date();
  const max = deps.maxEntries ?? 5000;
  type Art = { family?: string; signatureId?: string; kind: string; path: string; indicator?: string };
  const artifacts: Art[] = [];
  let seen = 0;

  const walk = async (d: string, rel: string, depth: number): Promise<void> => {
    if (depth > 6 || seen >= max || artifacts.length >= 200) return;
    let entries: ReaddirEntry[];
    try {
      entries = await readdir(d);
    } catch {
      return; // a subtree we cannot read is skipped; the top-level failure drives honest-unavailable below
    }
    for (const e of entries) {
      if (seen >= max || artifacts.length >= 200) return;
      seen++;
      const childRel = rel ? `${rel}/${e.name}` : e.name;
      const full = path.join(d, e.name);
      const famInPath = FAMILY_IN_NAME.exec(childRel);
      if (e.isDirectory) {
        // A directory named after a known stealer family is a high-confidence drop path.
        if (famInPath) artifacts.push({ family: famInPath[1], signatureId: `DROP:${famInPath[1].toLowerCase()}`, kind: "known-drop-path", path: childRel, indicator: `drop:${famInPath[1].toLowerCase()}` });
        await walk(full, childRel, depth + 1);
        continue;
      }
      // A file named after a known family (or in a family path) is a known signature (high confidence).
      if (famInPath) {
        artifacts.push({ family: famInPath[1], signatureId: `SIG:${famInPath[1].toLowerCase()}`, kind: "known-signature", path: childRel, indicator: `family:${famInPath[1].toLowerCase()}` });
      } else if (CRED_STORE_FILE.test(e.name)) {
        // A browser credential store present under an unexpected scanned path is an ACCESS marker (the file
        // name only; the content is never read), low confidence unless corroborated.
        artifacts.push({ kind: "browser-credential-store-access", path: childRel, indicator: "browser-cred-store" });
      } else if (COOKIE_STORE_FILE.test(e.name)) {
        artifacts.push({ kind: "cookie-store-access", path: childRel, indicator: "browser-cookie-store" });
      } else if (STEALER_LOG_STAGING.test(e.name)) {
        artifacts.push({ kind: "stealer-log-staging", path: childRel, indicator: "stealer-log-staging" });
      } else if (PERSISTENCE_FILE.test(e.name)) {
        artifacts.push({ kind: "credential-harvest-persistence", path: childRel, indicator: "persistence" });
      }
    }
  };

  try {
    // Confirm the root is readable; an unreadable root is honest-unavailable, never an empty clean.
    await readdir(dir);
  } catch {
    return null;
  }
  await walk(dir, "", 0);
  return JSON.stringify({ scanEnd: now.toISOString(), source: "estate-fs-scan", artifacts });
}

// The estate-direct infostealer evidence, config-gated by KORRITH_INFOSTEALER_SCAN_DIR (a read-only mount of
// the host path to scan). Returns the evidence JSON string, or null (honest-unavailable) when unconfigured
// or unreadable.
export function isInfostealerDirConfigured(): boolean {
  return typeof process.env.KORRITH_INFOSTEALER_SCAN_DIR === "string" && process.env.KORRITH_INFOSTEALER_SCAN_DIR.trim().length > 0;
}
export async function estateInfostealerEvidence(deps: InfostealerScanDeps = {}): Promise<string | null> {
  if (!isInfostealerDirConfigured()) return null;
  return scanInfostealerArtifacts(process.env.KORRITH_INFOSTEALER_SCAN_DIR!.trim(), deps);
}

// The default infostealer evidence source the estate sweep wires into runInfostealer: prefer the direct
// read-only artifact scan (KORRITH_INFOSTEALER_SCAN_DIR), else the host agent's deep-check evidence file
// (KORRITH_INFOSTEALER_SCAN_FILE), else null (honest-unavailable). Read-only throughout.
export async function defaultInfostealerEvidence(deps: InfostealerScanDeps = {}): Promise<string | null> {
  const fromDir = await estateInfostealerEvidence(deps);
  if (fromDir != null) return fromDir;
  const file = process.env.KORRITH_INFOSTEALER_SCAN_FILE;
  if (file && file.trim()) {
    try { return await fsReadFile(file.trim(), "utf8"); } catch { return null; }
  }
  return null;
}

// ---- (2) File-integrity (FIM) source: hash files against a baseline; HASHES / PATHS only, never content ----

export type FimBaseline = Record<string, string>; // path -> sha256
export type FimScanResult = { source: string; changes24h: number; filesHashed: number };
export type FimScanDeps = {
  readdir?: (dir: string) => Promise<ReaddirEntry[]>;
  // Reads a file's BYTES to compute its hash. The bytes are hashed and discarded; never stored or surfaced.
  hashFile?: (p: string) => Promise<string | null>;
  // The baseline of known-good hashes (a prior recorded baseline). null/empty means "first run, record the
  // baseline" (no change asserted), never a fabricated mass-change.
  baseline?: FimBaseline | null;
  maxFiles?: number;
};

async function sha256File(p: string): Promise<string | null> {
  try {
    const buf = await fsReadFile(p);
    return createHash("sha256").update(buf).digest("hex");
  } catch {
    return null;
  }
}

// Scan a directory read-only and count files whose hash differs from the baseline (changed/added) plus
// removed baseline entries, as the mass-change signal. Returns null when the path cannot be read (honest-
// unavailable). HASHES / PATHS only: the file bytes are read transiently to compute the sha256 and are never
// stored or surfaced, so no file content leaves the reader.
export async function scanFileIntegrity(dir: string, deps: FimScanDeps = {}): Promise<FimScanResult | null> {
  const readdir = deps.readdir ?? (async (d: string) => (await fsReaddir(d, { withFileTypes: true })).map((e) => ({ name: e.name, isDirectory: e.isDirectory() })));
  const hashFile = deps.hashFile ?? sha256File;
  const baseline = deps.baseline ?? null;
  const max = deps.maxFiles ?? 5000;

  const current: FimBaseline = {};
  let filesHashed = 0;
  let rootReadable = false;
  const walk = async (d: string, rel: string, depth: number): Promise<void> => {
    if (depth > 8 || filesHashed >= max) return;
    let entries: ReaddirEntry[];
    try {
      entries = await readdir(d);
      if (depth === 0) rootReadable = true;
    } catch {
      return;
    }
    for (const e of entries) {
      if (filesHashed >= max) return;
      const childRel = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory) { await walk(path.join(d, e.name), childRel, depth + 1); continue; }
      const h = await hashFile(path.join(d, e.name));
      if (h == null) continue;
      current[childRel] = h; // path + hash only, never content
      filesHashed++;
    }
  };
  await walk(dir, "", 0);
  if (!rootReadable) return null; // honest-unavailable, never a fabricated 0-change clean

  // First run with no baseline: record the baseline, assert no change (never a fabricated mass-change).
  if (!baseline || Object.keys(baseline).length === 0) {
    return { source: "estate-fim", changes24h: 0, filesHashed };
  }
  let changes = 0;
  for (const [p, h] of Object.entries(current)) if (baseline[p] !== h) changes++; // changed or added
  for (const p of Object.keys(baseline)) if (!(p in current)) changes++; // removed
  return { source: "estate-fim", changes24h: changes, filesHashed };
}

// Config-gated by KORRITH_FIM_SCAN_DIR (a read-only mount). Returns the fim signal in the shape the
// identity-access snapshot consumes ({ source, changes24h }), or null (honest-unavailable). The baseline is
// supplied by the caller (a stored prior hash set); without it the first run records the baseline.
export function isFimConfigured(): boolean {
  return typeof process.env.KORRITH_FIM_SCAN_DIR === "string" && process.env.KORRITH_FIM_SCAN_DIR.trim().length > 0;
}
export async function estateFimSignal(baseline: FimBaseline | null, deps: FimScanDeps = {}): Promise<{ source: string; changes24h: number } | null> {
  if (!isFimConfigured()) return null;
  const r = await scanFileIntegrity(process.env.KORRITH_FIM_SCAN_DIR!.trim(), { ...deps, baseline });
  return r ? { source: r.source, changes24h: r.changes24h } : null;
}

// ---- (3) At-rest encryption source: the operator/deploy ASSERTION about disk/DB at-rest encryption ----
// IMPORTANT: these are operator/deploy-set assertion flags that echo themselves, NOT an independent host
// or storage reading (the containerized app cannot query at-rest encryption). crypto-inventory therefore
// renders an asserted flag as "operator-asserted, not independently verified", never a plain "enabled":
// asserting a clean from a self-echoing flag would be a fabricated clean. Null is honest-unavailable.

export type AtRestStatus = { database: "enabled" | "disabled" | null; backup: "enabled" | "disabled" | null };

function readAtRestFlag(v: string | undefined): "enabled" | "disabled" | null {
  if (v == null) return null;
  const s = v.trim().toLowerCase();
  if (s === "1" || s === "true" || s === "enabled" || s === "on") return "enabled";
  if (s === "0" || s === "false" || s === "disabled" || s === "off") return "disabled";
  return null;
}

// The estate at-rest encryption ASSERTION, parsed from the operator/deploy-set flags. null where not
// supplied (honest-unavailable); enabled/disabled is the raw OPERATOR ASSERTION (not an independent
// reading) which crypto-inventory renders as "operator-asserted, not independently verified".
export function estateAtRestStatus(env: NodeJS.ProcessEnv = process.env): AtRestStatus {
  return {
    database: readAtRestFlag(env.KORRITH_DB_ATREST_ENCRYPTED),
    backup: readAtRestFlag(env.KORRITH_BACKUP_ATREST_ENCRYPTED),
  };
}

// ---- (4) Identity deep-signal source: last-login (dormancy), service-account detail, token metadata ----
// ROLE / COUNT / METADATA only, never a name, email, or token value. The containerized estate app's minimal
// auth store cannot read these directly (no last-login column, no service-account model, no token table), so
// they are supplied by a read-only host evidence file the host writes (config-gated). Unconfigured /
// unreadable reads honest-unavailable, never a fabricated clean. The parser WHITELISTS only the safe
// metadata fields, so a name / email / token value in the evidence is dropped here.

export type IdentityDeepEvidence = {
  tokens: { source: string; sessionLifetimeDays: number | null; sessionRotationEnabled: boolean | null; tokens: { id: string; kind: string; ageDays: number; hasExpiry: boolean; rotatedWithinDays: number | null; scopeCount: number; overScoped: boolean }[] } | null;
  serviceAccounts: { source: string; total: number; interactiveLogin: number; overPrivileged: number; stale: number } | null;
  accountLifecycle: { source: string; dormantThresholdDays: number; dormantCount: number; overPrivilegedCount: number; privilegeDeltaSummary: string } | null;
};

const EMPTY_IDENTITY_DEEP: IdentityDeepEvidence = { tokens: null, serviceAccounts: null, accountLifecycle: null };

function n(v: unknown): number { return typeof v === "number" && Number.isFinite(v) ? v : 0; }
function b(v: unknown): boolean { return v === true; }
function safeStr(v: unknown, max = 60): string | null {
  if (typeof v !== "string") return null;
  const cleaned = v.replace(/[^A-Za-z0-9._:-]+/g, "").slice(0, max);
  return cleaned || null;
}

// A small allowlist of generic role / privilege / lifecycle words. The privilege-delta summary is the only
// free-text field a host identity producer supplies, so to honour PII-minimization we keep ONLY tokens from
// this vocabulary (plus bare numbers / percentages) and drop everything else. A personal name, email, or any
// other identifying token is therefore never retained, even if a producer mistakenly placed one in the field.
const SAFE_DELTA_VOCAB = new Set<string>([
  "admin", "administrator", "owner", "member", "guest", "viewer", "editor", "contributor", "reader", "writer",
  "user", "users", "service", "account", "accounts", "global", "tenant", "role", "roles", "group", "groups",
  "privilege", "privileges", "privileged", "permission", "permissions", "scope", "scopes", "access", "least",
  "over", "more", "than", "where", "suffices", "needs", "need", "hold", "holds", "grant", "grants", "granted",
  "elevated", "excess", "excessive", "unused", "stale", "dormant", "inactive", "and", "or", "for", "with",
  "read", "write", "all", "full", "directory", "mail", "send", "to", "the", "a", "of", "right", "sized",
]);
// Keep only allowlisted role / privilege words (case-insensitive) and bare numbers / percentages; drop the
// rest. Trailing connective words are trimmed so the safe-failure output reads cleanly.
function safeDeltaSummary(v: unknown, max = 120): string {
  if (typeof v !== "string") return "";
  const kept = v
    .split(/\s+/)
    .map((w) => w.replace(/[^A-Za-z0-9%]+/g, ""))
    .filter((w) => w.length > 0 && (SAFE_DELTA_VOCAB.has(w.toLowerCase()) || /^\d+%?$/.test(w)));
  const TRAILING_CONNECTIVE = new Set(["for", "with", "and", "or", "to", "the", "a", "of", "where", "than"]);
  while (kept.length > 0 && TRAILING_CONNECTIVE.has(kept[kept.length - 1].toLowerCase())) kept.pop();
  return kept.join(" ").slice(0, max);
}

// Parse the host identity deep-signal evidence into the PII-minimized shape, whitelisting ONLY metadata /
// role / count fields. Any name / email / token value in the evidence is NOT read. Pure and exported for the
// test. Returns the all-null honest-unavailable shape when the evidence is missing or unparseable.
export function parseIdentityDeepEvidence(raw: string | null): IdentityDeepEvidence {
  if (!raw) return EMPTY_IDENTITY_DEEP;
  let data: unknown;
  try { data = JSON.parse(raw); } catch { return EMPTY_IDENTITY_DEEP; }
  if (!data || typeof data !== "object") return EMPTY_IDENTITY_DEEP;
  const d = data as Record<string, unknown>;
  const out: IdentityDeepEvidence = { tokens: null, serviceAccounts: null, accountLifecycle: null };

  const t = d.tokens && typeof d.tokens === "object" ? (d.tokens as Record<string, unknown>) : null;
  if (t) {
    const items = Array.isArray(t.tokens) ? t.tokens : [];
    out.tokens = {
      source: safeStr(t.source) ?? "host-agent",
      sessionLifetimeDays: typeof t.sessionLifetimeDays === "number" ? t.sessionLifetimeDays : null,
      sessionRotationEnabled: typeof t.sessionRotationEnabled === "boolean" ? t.sessionRotationEnabled : null,
      // Whitelist ONLY token metadata: an opaque id, a safe kind label, age, expiry presence, rotation and
      // scope count. NEVER a token value, name, or any other field.
      tokens: items.map((itRaw) => {
        const it = (itRaw && typeof itRaw === "object" ? itRaw : {}) as Record<string, unknown>;
        return { id: safeStr(it.id) ?? "tok", kind: safeStr(it.kind) ?? "token", ageDays: n(it.ageDays), hasExpiry: b(it.hasExpiry), rotatedWithinDays: typeof it.rotatedWithinDays === "number" ? it.rotatedWithinDays : null, scopeCount: n(it.scopeCount), overScoped: b(it.overScoped) };
      }).slice(0, 200),
    };
  }
  const sa = d.serviceAccounts && typeof d.serviceAccounts === "object" ? (d.serviceAccounts as Record<string, unknown>) : null;
  if (sa) out.serviceAccounts = { source: safeStr(sa.source) ?? "host-agent", total: n(sa.total), interactiveLogin: n(sa.interactiveLogin), overPrivileged: n(sa.overPrivileged), stale: n(sa.stale) };
  const al = d.accountLifecycle && typeof d.accountLifecycle === "object" ? (d.accountLifecycle as Record<string, unknown>) : null;
  if (al) out.accountLifecycle = { source: safeStr(al.source) ?? "host-agent", dormantThresholdDays: n(al.dormantThresholdDays) || 90, dormantCount: n(al.dormantCount), overPrivilegedCount: n(al.overPrivilegedCount), privilegeDeltaSummary: safeDeltaSummary(al.privilegeDeltaSummary) };
  return out;
}

// Config-gated by KORRITH_IDENTITY_DEEP_FILE (a read-only host evidence file). Returns the PII-minimized
// deep signals, or the all-null honest-unavailable shape when unconfigured / unreadable.
export function isIdentityDeepConfigured(): boolean {
  return typeof process.env.KORRITH_IDENTITY_DEEP_FILE === "string" && process.env.KORRITH_IDENTITY_DEEP_FILE.trim().length > 0;
}
export async function estateIdentityDeep(deps: { readFile?: (p: string) => Promise<string> } = {}): Promise<IdentityDeepEvidence> {
  if (!isIdentityDeepConfigured()) return EMPTY_IDENTITY_DEEP;
  const read = deps.readFile ?? ((p: string) => fsReadFile(p, "utf8"));
  let raw: string | null = null;
  try { raw = await read(process.env.KORRITH_IDENTITY_DEEP_FILE!.trim()); } catch { return EMPTY_IDENTITY_DEEP; }
  return parseIdentityDeepEvidence(raw);
}
