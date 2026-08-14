import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import type { Prisma, Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import type { PatchEvidence } from "@/lib/finding-evidence-schema";
import { recordEvent } from "@/lib/events";
import { scannerRunError, scannerEnv, scannerWorkdir, type ScanRun, asScanRun } from "@/lib/agents/scan-run";
import { currentCapabilitySignal } from "@/lib/sweep-abort";
import { parseServerVersions, enrichEol, type DisclosedVersion, type EolItem } from "@/lib/agents/eol";
import type { ActiveScope } from "@/lib/profile";

/*
 * os-patch: operating-system package PATCH POSTURE of the target's OWN container
 * image, the next Layer 2 capability and a sibling of vuln-scan / config-posture /
 * sbom. It runs a Trivy IMAGE scan of TRIVY_IMAGE_REF and reads the OS package layer:
 * the OS family, the total OS package count, and which OS packages have an available
 * security update (a published fixed version).
 *
 * Clear separation of concerns:
 *   - os-patch reports PATCH STATUS only: how many OS packages have an available
 *     security update and the patch-lag summary. It NEVER lists the CVEs (vuln-scan
 *     owns those), the CIS misconfigurations (config-posture owns those), or the full
 *     component inventory (sbom owns that). It reports package COUNTS and names, not
 *     CVE ids, so it does not duplicate vuln-scan.
 *
 * Honest states (never a clean bill if it could not read the OS layer):
 *   - unavailable when TRIVY_IMAGE_REF is unset, the scan cannot run, or the image
 *     has no scannable OS package database (e.g. a distroless/scratch image), each
 *     with the real reason;
 *   - clean only when the OS layer was read and every package is current;
 *   - found when one or more OS packages have an available security update.
 *
 * Profile-agnostic: the runner takes an image ref. The estate is the first target
 * (its deployed image via TRIVY_IMAGE_REF); a client host lights it up via the same
 * path when its agent provides that host's image ref, so the catalog/panels show the
 * roadmap state for a client until then. Findings are estate-only (entityType
 * "platform"); the posture score is unchanged (a separate hygiene dimension).
 */

export const OS_PATCH_AGENT = "os-patch";

// A patch-lag threshold: at or above this many OS packages with available updates the
// finding escalates from medium to high (the host is materially behind on patches).
const PATCH_LAG_THRESHOLD = 20;

export type PackageUpdate = { name: string; installed: string; fixed: string };
export type OsPatchStatus = "found" | "clean" | "unavailable";

export type OsPatchResult = {
  status: OsPatchStatus;
  osFamily: string | null;
  totalOsPackages: number;
  updates: PackageUpdate[]; // distinct OS packages with an available security update
  readOsLayer: boolean;
  error: string | null;
};

type Json = Record<string, unknown>;
function obj(v: unknown): Json | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : null;
}
function str(v: unknown): string | null {
  return typeof v === "string" && v ? v : null;
}

// Parse `trivy image --scanners vuln --list-all-pkgs --format json` output into the
// OS patch posture: the OS family, the total OS package count, and the DISTINCT OS
// packages that have a published fixed version (an available security update). Pure
// and exported so the mapping is tested against representative Trivy output without
// the binary or a real image. Only the OS package class is read; language packages,
// CIS misconfig and the CVE ids themselves are intentionally NOT reported here.
export function parseOsPatch(raw: string): { osFamily: string | null; totalOsPackages: number; updates: PackageUpdate[]; readOsLayer: boolean } {
  let data: { Results?: Array<Record<string, unknown>> };
  try {
    data = JSON.parse(raw);
  } catch {
    return { osFamily: null, totalOsPackages: 0, updates: [], readOsLayer: false };
  }
  let osFamily: string | null = null;
  let totalOsPackages = 0;
  let readOsLayer = false;
  const byPkg = new Map<string, PackageUpdate>();
  for (const result of data.Results ?? []) {
    // Only the OS package class is patch posture (Class "os-pkgs").
    if (str(result.Class) !== "os-pkgs") continue;
    readOsLayer = true;
    if (!osFamily) osFamily = str(result.Type);
    const pkgs = Array.isArray((result as { Packages?: unknown }).Packages) ? (result as { Packages: unknown[] }).Packages : [];
    totalOsPackages += pkgs.length;
    const vulns = Array.isArray((result as { Vulnerabilities?: unknown }).Vulnerabilities) ? (result as { Vulnerabilities: Array<Record<string, unknown>> }).Vulnerabilities : [];
    for (const vRaw of vulns) {
      const v = obj(vRaw);
      if (!v) continue;
      const fixed = str(v.FixedVersion);
      const name = str(v.PkgName);
      // A package counts toward patch posture only when a fixed version is published
      // (a real available security update). No fixed version is not a patch item.
      if (!name || !fixed) continue;
      if (!byPkg.has(name)) byPkg.set(name, { name, installed: str(v.InstalledVersion) ?? "unknown", fixed });
    }
  }
  return { osFamily, totalOsPackages, updates: [...byPkg.values()].sort((a, b) => a.name.localeCompare(b.name)), readOsLayer };
}

// Is the Trivy binary available? (Installed in the production image; absent in the sandbox.)
function trivyAvailable(): Promise<boolean> {
  return new Promise((resolve) => {
    execFile("trivy", ["--version"], { timeout: 8000 }, (err) => resolve(!err));
  });
}

// The STABLE Trivy cache directory for os-patch. The vuln DB must persist across runs so a one-time
// download (on an empty cache) is reused on every later sweep. TRIVY_CACHE_DIR wins when set (a pre-baked
// image cache); otherwise a stable per-box path under the OS temp dir, NOT a fresh per-run workdir (which
// would make every run see an empty DB). Exported for the test.
export function osPatchCacheDir(): string {
  return process.env.TRIVY_CACHE_DIR?.trim() || path.join(os.tmpdir(), "korrith-trivy-cache");
}

// Is the Trivy vulnerability DB already present in the cache? Trivy stores it at <cacheDir>/db/trivy.db.
// When present we can safely skip the DB update (fast, no network); when absent we must let Trivy download
// it (otherwise --skip-db-update leaves Trivy with no DB and the scan errors). Pure, exported for the test.
export function trivyDbPresent(cacheDir: string): boolean {
  try {
    return fs.existsSync(path.join(cacheDir, "db", "trivy.db"));
  } catch {
    return false;
  }
}

// Build the Trivy args. --skip-db-update is added ONLY when the DB is already present; on an empty cache it
// is omitted so Trivy downloads/updates the DB once (it then persists in the stable cache and later runs
// take the fast skip-update path). Pure, exported for the test.
export function osPatchTrivyArgs(target: { imageRef: string; rootfsTarget: string }, dbPresent: boolean): string[] {
  const head = target.imageRef
    ? ["image", "--quiet", "--scanners", "vuln", "--list-all-pkgs"]
    : ["rootfs", "--quiet", "--scanners", "vuln", "--list-all-pkgs"];
  if (dbPresent) head.push("--skip-db-update");
  head.push("--format", "json", target.imageRef || target.rootfsTarget);
  return head;
}

// The child env for the Trivy spawn: the FULL process env (PATH preserved) plus a writable HOME/TMPDIR and
// the STABLE cache dir (so a downloaded DB persists across runs). Exported for the env test.
export function trivyImageEnv(dir: string): NodeJS.ProcessEnv {
  return scannerEnv({
    HOME: dir,
    TMPDIR: dir,
    TRIVY_CACHE_DIR: osPatchCacheDir(),
  });
}

function defaultTrivy(args: string[]): Promise<ScanRun> {
  return new Promise((resolve) => {
    const { dir, cleanup } = scannerWorkdir("trivy-ospatch-");
    execFile("trivy", args, { timeout: 240_000, maxBuffer: 64 * 1024 * 1024, env: trivyImageEnv(dir), signal: currentCapabilitySignal() }, (_err, stdout, stderr) => {
      cleanup();
      resolve({ stdout: stdout || "", stderr: stderr || "" });
    });
  });
}

// A scan only counts as having RUN when its output is the shape Trivy image produces
// (a JSON object with a Results array). A failed run does not, so it is never clean.
function trivyRan(raw: string): boolean {
  try {
    const d = JSON.parse(raw) as Record<string, unknown>;
    return Boolean(d) && Array.isArray((d as { Results?: unknown }).Results);
  } catch {
    return false;
  }
}

export async function runOsPatch(
  orgId: string,
  opts: {
    runTrivy?: (args: string[]) => Promise<string | ScanRun>;
    imageRef?: string;
    skip?: boolean;
    // Test override: force the DB-present decision instead of probing the real cache dir.
    dbPresent?: boolean;
  } = {}
): Promise<OsPatchResult> {
  const imageRef = opts.imageRef ?? process.env.TRIVY_IMAGE_REF ?? "";
  // The running container's own root filesystem: scanning it reads the deployed
  // image's OS package database (the Alpine apk DB at /lib/apk/db) directly, with no
  // registry-pullable image required. Overridable for tests / a non-default mount.
  const rootfsTarget = process.env.OS_PATCH_ROOTFS || "/";
  const runTrivy = opts.runTrivy ?? defaultTrivy;

  const unavailable = async (error: string): Promise<OsPatchResult> => {
    const r: OsPatchResult = { status: "unavailable", osFamily: null, totalOsPackages: 0, updates: [], readOsLayer: false, error };
    await recordOsPatchFindings(orgId, r);
    return r;
  };

  if (opts.skip) return unavailable("os-patch skipped in this environment");
  if (opts.runTrivy == null && !(await trivyAvailable())) return unavailable("Trivy not installed in this environment");

  // Scan target: an explicit image reference (TRIVY_IMAGE_REF) when set, else SELF-SCAN
  // the running container's own rootfs. The local-build (Coolify) setup does not push a
  // registry-pullable image, so the rootfs self-scan is the default and reads the same
  // deployed OS package layer with no fragile image plumbing.
  // --skip-db-update ONLY when the vuln DB is already in the stable cache; on an empty cache Trivy is
  // allowed to download it once (so a fresh box self-heals instead of erroring on a missing DB).
  const dbPresent = opts.dbPresent ?? trivyDbPresent(osPatchCacheDir());
  const args = osPatchTrivyArgs({ imageRef, rootfsTarget }, dbPresent);
  const targetLabel = imageRef ? `image ${imageRef}` : "running container rootfs";

  let res: ScanRun;
  try {
    res = asScanRun(await runTrivy(args));
  } catch (e) {
    return unavailable(scannerRunError(e instanceof Error ? e.message : "", `Trivy ${imageRef ? "image" : "rootfs"} scan failed to run`));
  }
  if (!trivyRan(res.stdout)) {
    return unavailable(scannerRunError(res.stderr, `Trivy ${imageRef ? "image" : "rootfs"} scan of the ${targetLabel} produced no result`));
  }

  const { osFamily, totalOsPackages, updates, readOsLayer } = parseOsPatch(res.stdout);
  // No scannable OS package database (e.g. a distroless/scratch image, or a rootfs with
  // no apk/dpkg DB): an honest unavailable, never a clean bill that implies the OS is
  // fully patched.
  if (!readOsLayer) {
    return unavailable("no scannable OS package database was found (no OS package layer to read)");
  }

  const status: OsPatchStatus = updates.length > 0 ? "found" : "clean";
  const result: OsPatchResult = { status, osFamily, totalOsPackages, updates, readOsLayer, error: null };
  await recordOsPatchFindings(orgId, result);
  return result;
}

const clean = (s: string) => s.replace(/\s*[—–]\s*/g, " - ").replace(/\s{2,}/g, " ").trim();

// Build the capability findings from an OsPatchResult. Pure and exported so the exact text AND
// the structured evidence are unit-testable without a live scan (Stage 1 pattern). S4 Stage 2:
// the "found" patch finding ALSO-writes its already-computed OsPatchResult facts as PatchEvidence
// (a superset of what the S2 patch extractor parses). The title/recommendation text is UNCHANGED
// (byte-for-byte). The "unavailable" finding is an availability/error finding, not a patch-facts
// finding, so it carries no evidence (updateCount 0 would misread) and keeps the text fallback.
// osFamily in the evidence is the REAL value or null, never the text's "OS" display fallback.
export function buildOsPatchFindingInputs(r: OsPatchResult): CapabilityFindingInput[] {
  const inputs: CapabilityFindingInput[] = [];
  if (r.status === "unavailable") {
    inputs.push({
      title: "OS patch posture unavailable",
      severity: "low",
      recommendation: clean(`The OS package patch posture of the running container could not be read, so the OS is not asserted current (no clean bill implied). Underlying reason: ${r.error ?? "the scan was unavailable"}. Ensure Trivy can read the running container's OS package layer (or set TRIVY_IMAGE_REF to a pullable image), then re-scan.`),
    });
  } else if (r.status === "found") {
    const n = r.updates.length;
    const lag = n >= PATCH_LAG_THRESHOLD;
    const names = r.updates.slice(0, 12).map((u) => u.name).join(", ");
    const evidence: PatchEvidence = {
      type: "patch",
      osFamily: r.osFamily,
      updateCount: n,
      updates: r.updates.map((u) => ({ name: u.name, installed: u.installed, fixed: u.fixed })),
      totalOsPackages: r.totalOsPackages,
    };
    inputs.push({
      title: clean(`${n} OS package${n === 1 ? "" : "s"} have available security updates${lag ? " (patch lag exceeds threshold)" : ""}`).slice(0, 200),
      severity: (lag ? "high" : "medium") as Severity,
      recommendation: clean(`${n} of ${r.totalOsPackages} OS package${r.totalOsPackages === 1 ? "" : "s"} in the deployed ${r.osFamily ?? "OS"} image have a published security update available${lag ? `, exceeding the patch-lag threshold of ${PATCH_LAG_THRESHOLD}` : ""}: ${names}${n > 12 ? `, +${n - 12} more` : ""}. Apply the OS security updates or rebuild from an updated base image, then re-scan. This is patch posture (the package update status); the specific CVEs are owned by vuln-scan and not duplicated here. Control mapping: CIS Control 7 (Continuous Vulnerability Management), NIST SP 800-53 SI-2 (Flaw Remediation), ISO 27001 A.8.8.`),
      evidence: evidence as unknown as Prisma.InputJsonValue,
    });
  }
  return inputs;
}

// Record the OS patch posture as an estate-only insight (entityType "platform") and a
// coverage event. Supersedes the prior set first. A patch-posture finding reports the
// COUNT of OS packages with available updates and their names, never the CVE ids
// (vuln-scan owns those). An unavailable read carries the real reason, never clean.
export async function recordOsPatchFindings(orgId: string, r: OsPatchResult): Promise<void> {
  // The event is recorded FIRST so its id is the proof stored on any finding the Layer
  // 2 verification loop resolves this sweep (the OS packages now updated).
  const ev = await recordEvent({
    orgId,
    source: OS_PATCH_AGENT,
    type: "os-patch.scanned",
    severity: "info",
    entityType: "platform",
    entityId: orgId,
    payload: {
      status: r.status,
      osFamily: r.osFamily,
      totalOsPackages: r.totalOsPackages,
      updateCount: r.updates.length,
      // Package names only (safe metadata), never CVE ids, for the report/panel.
      updates: r.updates.slice(0, 24).map((u) => ({ name: u.name, installed: u.installed, fixed: u.fixed })),
      patchLag: r.updates.length >= PATCH_LAG_THRESHOLD,
      error: r.status === "unavailable" ? r.error : null,
    },
  });

  const inputs = buildOsPatchFindingInputs(r);

  await reconcileCapabilityFindings(
    orgId,
    { sourceAgent: OS_PATCH_AGENT, entityType: "platform", entityId: orgId },
    { scanRan: r.status !== "unavailable", findings: inputs, scanEventId: ev.id }
  );
}

export type OsPatchStateInfo = {
  status: OsPatchStatus;
  osFamily: string | null;
  totalOsPackages: number;
  updateCount: number;
  updates: PackageUpdate[];
  patchLag: boolean;
  error: string | null;
  scannedAt: Date;
};

export async function osPatchState(orgId: string): Promise<OsPatchStateInfo | null> {
  const ev = await prisma.event.findFirst({
    where: { orgId, source: OS_PATCH_AGENT, type: "os-patch.scanned" },
    orderBy: { createdAt: "desc" },
    select: { payload: true, createdAt: true },
  });
  if (!ev) return null;
  const p = (ev.payload ?? {}) as Record<string, unknown>;
  const status: OsPatchStatus = p.status === "found" || p.status === "clean" || p.status === "unavailable" ? p.status : "unavailable";
  const updates = Array.isArray(p.updates) ? (p.updates as PackageUpdate[]) : [];
  return {
    status,
    osFamily: typeof p.osFamily === "string" ? p.osFamily : null,
    totalOsPackages: typeof p.totalOsPackages === "number" ? p.totalOsPackages : 0,
    updateCount: typeof p.updateCount === "number" ? p.updateCount : 0,
    updates,
    patchLag: p.patchLag === true,
    error: typeof p.error === "string" ? p.error : null,
    scannedAt: ev.createdAt,
  };
}

export async function osPatchHasRun(orgId: string): Promise<boolean> {
  const s = await osPatchState(orgId);
  return s != null && s.status !== "unavailable";
}

// ---- end-of-life (EOL) context -----------------------------------------------
// Extends os-patch with a server/runtime lifecycle view, sourced from endoflife.date
// (Part C): the estate's own OS release and Node runtime, and the outside-in service
// versions disclosed in a client domain's Server / X-Powered-By headers. The base
// os-patch (OS package patch posture) is unchanged; this is an added context block.

export const OS_EOL_EVENT = "os-eol.scanned";

export type OsEolItem = EolItem & { domain: string | null };
export type OsEolContext = {
  assessed: boolean; // an EOL read has run for this scope
  available: boolean; // at least one product's EOL cycles were read (else feed unavailable)
  reason: string | null; // the real reason when the feed was unavailable
  items: OsEolItem[];
  eolCount: number;
  outdatedCount: number;
  notDisclosedCount: number;
};

// The box's own OS release (from /etc/os-release) and Node runtime, as disclosed versions
// for the EOL check. Injectable for the test (no real /etc/os-release or process.version).
export function estateRuntimeVersions(opts: { osRelease?: string; nodeVersion?: string } = {}): DisclosedVersion[] {
  const out: DisclosedVersion[] = [];
  const node = (opts.nodeVersion ?? process.version).replace(/^v/, "");
  if (/^[0-9]/.test(node)) out.push({ product: "node", version: node, source: "Node runtime (process.version)", raw: `node ${node}` });
  let osr = opts.osRelease;
  if (osr == null) { try { osr = fs.readFileSync("/etc/os-release", "utf8"); } catch { osr = ""; } }
  const id = /^ID=("?)([a-z0-9._-]+)\1/im.exec(osr ?? "")?.[2] ?? null;
  const ver = /^VERSION_ID=("?)([0-9][0-9._-]*)\1/im.exec(osr ?? "")?.[2] ?? null;
  if (id) out.push({ product: id, version: ver, source: "OS release (/etc/os-release)", raw: `${id} ${ver ?? ""}`.trim() });
  return out;
}

type OsEolOpts = {
  osRelease?: string;
  nodeVersion?: string;
  fetchEol?: (slug: string) => Promise<{ raw: string | null; reason: string | null }>;
  now?: Date;
};

// Gather the disclosed versions for a scope: estate = the box's own OS + Node runtime
// (internal); client = the service versions disclosed outside-in in its domains' headers.
async function disclosedForScope(orgId: string, scope: ActiveScope, opts: OsEolOpts): Promise<(DisclosedVersion & { domain: string | null })[]> {
  if (scope.kind === "estate") {
    return estateRuntimeVersions(opts).map((d) => ({ ...d, domain: null }));
  }
  const sites = await prisma.site.findMany({ where: { orgId, clientId: scope.clientId, domain: { isNot: null } }, include: { domain: true } });
  const siteIds = sites.map((s) => s.id);
  const domainBySite = new Map(sites.map((s) => [s.id, s.domain?.name ?? ""]));
  if (siteIds.length === 0) return [];
  const events = await prisma.event.findMany({
    where: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: { in: siteIds } },
    orderBy: { createdAt: "desc" },
  });
  const latest = new Map<string, (typeof events)[number]>();
  for (const e of events) if (!latest.has(e.entityId)) latest.set(e.entityId, e);
  const out: (DisclosedVersion & { domain: string | null })[] = [];
  for (const [siteId, ev] of latest.entries()) {
    const p = (ev.payload ?? {}) as Record<string, unknown>;
    const headers = p.headers && typeof p.headers === "object" ? (p.headers as Record<string, unknown>) : null;
    const observed = headers && headers.observed && typeof headers.observed === "object" ? (headers.observed as Record<string, string>) : null;
    for (const dv of parseServerVersions(observed)) out.push({ ...dv, domain: domainBySite.get(siteId) ?? null });
  }
  return out;
}

// Compute the EOL context for a scope and record it as an os-eol.scanned event. Each
// product's endoflife.date cycles are fetched ONCE (cached). The feed is injectable and
// fails gracefully to honest-unavailable; the base os-patch result is never dropped.
export async function runOsEol(orgId: string, scope: ActiveScope, opts: OsEolOpts = {}): Promise<OsEolContext> {
  const disclosed = await disclosedForScope(orgId, scope, opts);
  const enr = await enrichEol(disclosed, { fetchEol: opts.fetchEol, now: opts.now });
  const items: OsEolItem[] = enr.items.map((it, i) => ({ ...it, domain: disclosed[i]?.domain ?? null }));
  const ctx: OsEolContext = {
    assessed: true,
    available: enr.available,
    reason: enr.reason,
    items,
    eolCount: items.filter((i) => i.status === "eol").length,
    outdatedCount: items.filter((i) => i.status === "outdated").length,
    notDisclosedCount: items.filter((i) => i.status === "not-disclosed").length,
  };
  const entity = scope.kind === "client" ? { entityType: "client", entityId: scope.clientId } : { entityType: "platform", entityId: orgId };
  await recordEvent({
    orgId,
    source: OS_PATCH_AGENT,
    type: OS_EOL_EVENT,
    severity: "info",
    entityType: entity.entityType,
    entityId: entity.entityId,
    payload: { available: ctx.available, reason: ctx.reason, items: ctx.items.slice(0, 40), eolCount: ctx.eolCount, outdatedCount: ctx.outdatedCount, notDisclosedCount: ctx.notDisclosedCount },
  });
  return ctx;
}

// Read back the latest EOL context for a scope, or null when none has run. Drives the EOL
// block inside the os-patch report/panel sections on both profiles.
export async function osEolForScope(orgId: string, scope: ActiveScope): Promise<OsEolContext | null> {
  const entity = scope.kind === "client" ? { entityType: "client", entityId: scope.clientId } : { entityType: "platform", entityId: orgId };
  const ev = await prisma.event.findFirst({
    where: { orgId, source: OS_PATCH_AGENT, type: OS_EOL_EVENT, entityType: entity.entityType, entityId: entity.entityId },
    orderBy: { createdAt: "desc" },
    select: { payload: true },
  });
  if (!ev) return null;
  const p = (ev.payload ?? {}) as Record<string, unknown>;
  const items = Array.isArray(p.items) ? (p.items as OsEolItem[]) : [];
  return {
    assessed: true,
    available: p.available === true,
    reason: typeof p.reason === "string" ? p.reason : null,
    items,
    eolCount: typeof p.eolCount === "number" ? p.eolCount : 0,
    outdatedCount: typeof p.outdatedCount === "number" ? p.outdatedCount : 0,
    notDisclosedCount: typeof p.notDisclosedCount === "number" ? p.notDisclosedCount : 0,
  };
}
