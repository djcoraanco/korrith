import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import { recordAudit } from "@/lib/audit";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { resolveHostAsset, resolveWebappAsset } from "@/lib/asset-record";
import { maybeAlertHostCompromise, type DispatchFn } from "@/lib/alerts";
import { HOST_AGENT_FINDING_PREFIX } from "@/lib/cyber";

/*
 * Host-agent evidence to scored findings. Ingested, signed agent evidence is turned into
 * first-class findings using the SAME finding model, severity and control mapping the estate's
 * direct Layer 2 readers use, sourced from the agent's signed evidence for that client. The
 * findings flow into the unified set (insightsForClient), so they move the security finding
 * tallies, hit compliance, populate the exposure graph, feed Argus (grounded via derivedFrom),
 * and land in the reports, exactly like the estate's own Layer 2 findings.
 *
 * Honest states: a finding is created only from a payload that ACTUALLY READ (status clean or
 * found). A payload that could not read (status unavailable or stale) never resolves a prior
 * finding (scanRan false), so a silent or unreadable agent never produces a fabricated clean; the
 * capability simply reads unavailable while the last real signed findings stand. A clean signed
 * read resolves prior findings (a passing re-scan), exactly like the estate.
 *
 * No double-count: the host-internal capabilities have no client-side direct read (they are
 * host-gated), so the agent is the sole source. cms-inventory is the authoritative inside-WordPress
 * read of the same components the outside-in cms-scan fingerprints; when fresh agent cms-inventory
 * evidence covers a site, the outside-in cms-scan findings for that site are superseded (freshest
 * signed evidence authoritative). The estate owned-asset path keeps its direct reads authoritative
 * and produces NO agent findings, so the estate's Layer 2 behaviour is preserved and never doubled.
 *
 * PII discipline: every finding carries role and count only, never a name, email or file content
 * (the ingest PII guard already enforces this on the payload; the converters read counts and safe
 * identifiers only).
 */

// Mirror of the estate readers' thresholds (kept local so this module does not couple to their
// internals); identical values, identical severity behaviour.
const PATCH_LAG_THRESHOLD = 20; // os-patch: at/above this many available updates is patch lag (high)
const END_USER_SPIKE_24H = 5; // identity-access: at/above this many new end-users in 24h is a spike
const FIM_MASS_CHANGE_24H = 50; // identity-access: at/above this many file changes in 24h is a burst

// The sourceAgent for a host-agent finding encodes the capability and host, so each (capability,
// host) reconciles independently and a finding always classifies as its capability.
export function agentFindingSource(capability: string, host: string): string {
  return `${HOST_AGENT_FINDING_PREFIX}${capability}::${host}`;
}

function obj(v: unknown): Record<string, unknown> | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}
function arr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}
function num(v: unknown): number {
  return typeof v === "number" && Number.isFinite(v) ? v : 0;
}
function str(v: unknown): string {
  return typeof v === "string" ? v : "";
}
// Normalize whitespace only. Titles are sliced to 200 by reconcileCapabilityFindings/createInsight;
// recommendations are NOT length-clipped (their control mappings ride at the end, exactly as the
// estate readers leave them full-length).
function clip(s: string): string {
  return s.replace(/\s{2,}/g, " ").trim();
}
const SEVS: Severity[] = ["info", "low", "medium", "high", "critical"];
function sev(v: unknown, fallback: Severity = "low"): Severity {
  const s = String(v).toLowerCase();
  return (SEVS as string[]).includes(s) ? (s as Severity) : fallback;
}
// Cap an agent-reported config severity at high, mirroring the estate config-posture scale (the
// agent's reported severity can never escalate the curated scale above high).
function configSev(v: unknown): Severity {
  const s = sev(v, "low");
  return s === "critical" ? "high" : s;
}

export type AgentEvidenceStatus = "found" | "clean" | "unavailable" | "stale";
export function evidenceStatus(payload: unknown): AgentEvidenceStatus {
  const p = obj(payload);
  const s = String(p?.status ?? "unavailable").toLowerCase();
  if (s === "found" || s === "clean" || s === "stale") return s;
  return "unavailable";
}

// ---- per-capability converters (the agent evidence payload to findings) ----------------------
// Each mirrors the estate reader's finding shape, severity and control mapping, sourced from the
// signed agent payload for `host`. Honest-unavailable yields a coverage-gap finding; clean yields
// none; found yields the real findings. PII-free: counts and safe identifiers only.

function osPatchFindings(p: Record<string, unknown>, host: string): CapabilityFindingInput[] {
  const status = evidenceStatus(p);
  if (status === "unavailable") {
    return [{ title: clip(`OS patch posture unavailable on ${host}`), severity: "low", recommendation: clip(`The OS package patch posture of ${host} could not be read, so the OS is not asserted current (no clean bill implied). Underlying reason: ${str(p.error) || "the read was unavailable"}. Restore the agent's read on the host and re-report.`) }];
  }
  // The signed payload carries update package NAMES as a string array (the PII guard forbids
  // arrays of objects, so itemized data is sent as strings or object-maps, never account-like rows).
  const updates = arr(p.updates).map(str).filter(Boolean);
  const n = updates.length || num(p.updateCount);
  if (status === "clean" || n === 0) return [];
  const total = num(p.totalOsPackages);
  const lag = n >= PATCH_LAG_THRESHOLD;
  const names = updates.slice(0, 12).join(", ");
  return [{
    title: clip(`${n} OS package${n === 1 ? "" : "s"} have available security updates on ${host}${lag ? " (patch lag exceeds threshold)" : ""}`),
    severity: (lag ? "high" : "medium") as Severity,
    recommendation: clip(`${n}${total ? ` of ${total}` : ""} OS package${n === 1 ? "" : "s"} on ${host} have a published security update available${lag ? `, exceeding the patch-lag threshold of ${PATCH_LAG_THRESHOLD}` : ""}${names ? `: ${names}${n > 12 ? `, +${n - 12} more` : ""}` : ""}. Apply the OS security updates or rebuild from an updated base image, then re-report. This is patch posture (the package update status); the specific CVEs are owned by vuln-scan and not duplicated here. Control mapping: CIS Control 7 (Continuous Vulnerability Management), NIST SP 800-53 SI-2 (Flaw Remediation), ISO 27001 A.8.8.`),
  }];
}

function configPostureFindings(p: Record<string, unknown>, host: string): CapabilityFindingInput[] {
  const status = evidenceStatus(p);
  if (status === "unavailable") {
    return [{ title: clip(`Config-posture coverage unavailable on ${host}`), severity: "low", recommendation: clip(`The CIS configuration checks could not run on ${host}, so no configuration is asserted clean (no clean bill implied). Underlying reason: ${str(p.error) || "the scanner was unavailable"}. Restore the agent's read and re-report.`) }];
  }
  // Itemized failed checks arrive as an object MAP keyed by check id (value = the check detail),
  // so the payload carries no array of objects (the PII guard forbids those). Each entry becomes a
  // per-check finding with the estate's shape and severity scale.
  const checks = obj(p.checks);
  const entries = checks ? Object.entries(checks).map(([id, v]) => [id, obj(v) ?? {}] as const) : [];
  if (status === "clean" || (entries.length === 0 && num(p.findingCount) === 0)) return [];
  if (entries.length === 0) {
    // The payload reported a count but no itemized checks: an honest aggregate finding.
    const fc = num(p.findingCount);
    return [{ title: clip(`${fc} CIS configuration finding${fc === 1 ? "" : "s"} on ${host}`), severity: "medium", recommendation: clip(`${fc} secure-configuration check${fc === 1 ? "" : "s"} failed on ${host}. Apply the secure-configuration fixes the checks recommend and re-report. Control mapping: CIS Benchmarks, NIST SP 800-53 CM-6 (configuration settings), ISO 27001 A.8.9.`) }];
  }
  return entries.map(([checkId, c]) => {
    const where = str(c.target) ? `${str(c.target)}${c.line != null ? `:${num(c.line)}` : ""}` : host;
    const cis = str(c.cisControl) || "CIS Benchmarks";
    return {
      title: clip(`${checkId}: ${str(c.title) || "insecure configuration"} (${where})`),
      severity: configSev(c.severity),
      recommendation: clip(`Misconfiguration ${checkId} on ${host} (${where}). ${str(c.resolution) || "Apply the secure-configuration fix the check recommends."} Control mapping: ${cis}; NIST SP 800-53 CM-6 (configuration settings), ISO 27001 A.8.9. Re-report after the fix to confirm the insecure default is closed.`),
    };
  });
}

function identityAccessFindings(p: Record<string, unknown>, host: string): CapabilityFindingInput[] {
  const status = evidenceStatus(p);
  if (status === "unavailable") {
    return [{ title: clip(`Identity-access coverage unavailable on ${host}`), severity: "low", recommendation: clip(`The identity and access posture of ${host} could not be read, so no identity assurance is implied (no clean bill). Underlying reason: ${str(p.error) || "the read was unavailable"}. Restore the agent's read and re-report.`) }];
  }
  const out: CapabilityFindingInput[] = [];
  const privCount = num(p.privilegedCount);
  // 1) MFA posture: never imply MFA is on; not-enforced (or not expressible) is an honest finding.
  const mfaEnforced = p.mfaEnforcedForPrivileged === true;
  const mfaSupported = p.mfaSupported !== false;
  if (!mfaEnforced) {
    out.push({
      title: clip(`MFA not enforced for privileged accounts on ${host} (${privCount} privileged)`),
      severity: "medium",
      recommendation: mfaSupported
        ? `Enforce multi-factor authentication for every privileged (owner/admin) account on ${host}, then re-report. Maps to NIST SP 800-53 IA-2(1), ISO 27001 A.8.5, CIS Control 6.`
        : `The auth store on ${host} does not track or enforce MFA for privileged accounts, so MFA cannot be confirmed and is treated as not enforced. Add and enforce MFA for owner/admin accounts. Maps to NIST SP 800-53 IA-2(1), ISO 27001 A.8.5, CIS Control 6.`,
    });
  }
  // 2) New or newly elevated privileged accounts (counts only, never the accounts).
  const newPriv = num(p.newPrivileged);
  if (newPriv > 0) {
    out.push({
      title: clip(`${newPriv} new or newly elevated privileged account${newPriv === 1 ? "" : "s"} on ${host} since the last assessment`),
      severity: "high",
      recommendation: `A new or newly elevated privileged (owner/admin) account appeared on ${host} since the last assessment. Confirm each elevation was authorized; an unexpected new admin is a compromise indicator. Counts only are reported, never the accounts. Maps to NIST SP 800-53 AC-2/AC-6, ISO 27001 A.8.2.`,
    });
  }
  // 3) End-user account creation spike (aggregate only, never the accounts).
  const spike = num(p.endUserNew24h);
  if (spike >= END_USER_SPIKE_24H) {
    out.push({
      title: clip(`End-user account creation spike on ${host} (${spike} new in 24h)`),
      severity: "low",
      recommendation: `An unusually high number of end-user accounts were created on ${host} in the last 24 hours. Confirm the creations are expected (a real onboarding batch) rather than an account-creation abuse signal. Aggregate counts only; no end-user account is identified. Maps to NIST SP 800-53 AC-2.`,
    });
  }
  // 4) File-integrity: an honest unwired source, a real burst finding, never a clean bill from none.
  const fim = obj(p.fim);
  const fimState = str(fim?.state);
  const fimChanges = num(fim?.changes24h);
  const fimSource = str(fim?.source) || "the file-integrity source";
  if (fim == null || fimState === "unwired") {
    out.push({
      title: clip(`File-integrity monitoring source not wired on ${host}`),
      severity: "low",
      recommendation: `No file-integrity source is wired on ${host}, so a mass-change burst cannot be detected and no clean bill is implied. Wire a file-integrity source on the host to enable mass-change detection. Maps to NIST SP 800-53 SI-7, ISO 27001 A.8.9.`,
    });
  } else if (fimChanges >= FIM_MASS_CHANGE_24H || fimState === "change-detected") {
    out.push({
      title: clip(`File-integrity mass-change detected on ${host}${fimChanges ? ` (${fimChanges} files changed in 24h via ${fimSource})` : ""}`),
      severity: "high",
      recommendation: `A burst of file changes was reported by the file-integrity source on ${host} in the last 24 hours, a possible tampering or compromise indicator. Investigate the changed-file set on the host and confirm the changes were expected (a deploy) rather than unauthorized. Maps to NIST SP 800-53 SI-7, ISO 27001 A.8.9.`,
    });
  }
  return out;
}

function hostMalwareFindings(p: Record<string, unknown>, host: string): CapabilityFindingInput[] {
  const status = evidenceStatus(p);
  if (status === "unavailable") {
    return [{ title: clip(`Host malware-defence coverage unavailable on ${host}`), severity: "low", recommendation: clip(`The host malware-defence status of ${host} could not be read, so no clean bill is implied. Underlying reason: ${str(p.error) || "the read was unavailable"}. Restore the agent's read and re-report. Maps to CIS Control 10, NIST SP 800-53 SI-3.`) }];
  }
  if (status === "stale") {
    const age = num(p.ageHours);
    return [{ title: clip(`Host malware scan is stale on ${host}${age ? ` (last scan ${Math.round(age)}h ago)` : ""}`), severity: "medium", recommendation: `The malware scan evidence on ${host} is older than the freshness window, so no clean bill is implied. Run a fresh malware scan on the host. Maps to CIS Control 10, NIST SP 800-53 SI-3.` }];
  }
  const infected = num(p.infectedCount);
  if (status === "clean" || infected === 0) return [];
  const scanned = num(p.filesScanned);
  return [{
    title: clip(`Malware detected on ${host}: ${infected} infected file${infected === 1 ? "" : "s"}`),
    severity: "high" as Severity,
    recommendation: `The malware scanner detected ${infected} infected file${infected === 1 ? "" : "s"}${scanned ? ` of ${scanned} scanned` : ""} on ${host}. Isolate the host, quarantine and clean the infected files, and investigate the infection vector. File names are reported by basename only, never full paths or contents. Maps to CIS Control 10, NIST SP 800-53 SI-3.`,
  }];
}

function cmsInventoryFindings(p: Record<string, unknown>, host: string): CapabilityFindingInput[] {
  const status = evidenceStatus(p);
  const where = str(p.domain) || host;
  if (status === "unavailable") {
    return [{ title: clip(`WordPress component inventory unavailable on ${where}`), severity: "low", recommendation: clip(`The authoritative WordPress component inventory could not be read on ${where}: ${str(p.error) || "the read was unavailable"}. No component posture is asserted (no clean bill implied). Restore the plugin's read and re-report.`) }];
  }
  if (status === "clean") return [];
  const out: CapabilityFindingInput[] = [];
  if (p.coreOutdated === true) {
    out.push({ title: clip(`WordPress core outdated on ${where} (${str(p.coreVersion) || "unknown"}, latest ${str(p.coreLatest) || "unknown"})`), severity: "medium", recommendation: clip(`The WordPress core on ${where} is version ${str(p.coreVersion) || "unknown"}; the upstream latest is ${str(p.coreLatest) || "unknown"}. Update the core to the latest release. This is the authoritative inside-WordPress inventory reported by the agent. Control mapping: CIS Control 7 (Continuous Vulnerability Management), NIST SP 800-53 SI-2, ISO 27001 A.8.8.`) });
  }
  // Components arrive as an object MAP keyed by slug (value = the component detail), so the payload
  // carries no array of objects (the PII guard forbids those). Each entry becomes a finding.
  const components = obj(p.components);
  for (const [slug, cv] of components ? Object.entries(components) : []) {
    const c = obj(cv);
    if (!c) continue;
    const kind = str(c.kind) || "component";
    const version = str(c.version);
    const cves = arr(c.cves).map(str).filter(Boolean);
    if (cves.length) {
      out.push({ title: clip(`${kind} ${slug} ${version} has known vulnerabilities on ${where}`), severity: "high", recommendation: clip(`The ${kind} ${slug}${version ? ` ${version}` : ""} on ${where} has known vulnerabilities: ${cves.slice(0, 6).join(", ")}. Update ${slug}${str(c.latest) ? ` to ${str(c.latest)}` : " to the latest release"}, then re-report. Authoritative inside-WordPress inventory. Control mapping: CIS Control 7, NIST SP 800-53 SI-2.`) });
    } else if (c.outdated === true) {
      out.push({ title: clip(`${kind} ${slug} outdated on ${where} (${version}, latest ${str(c.latest) || "unknown"})`), severity: "low", recommendation: clip(`The ${kind} ${slug} on ${where} is version ${version}; the upstream latest is ${str(c.latest) || "unknown"}. Update it and re-report. Authoritative inside-WordPress inventory. Control mapping: CIS Control 7, NIST SP 800-53 SI-2.`) });
    }
  }
  return out;
}

// The honest last-verified phrase for a file-integrity payload: WHEN the hash sweep actually ran and the
// core version it verified against. The WordPress plugin sweeps on a cadence (daily by default) and ships
// the cached result between sweeps, so this renders the TRUE recency and NEVER implies a just-now check.
// Returns "" when the payload carries no verifiedAt (an older plugin), so the existing wording is unchanged
// (backward-compatible).
export function integrityVerifiedNote(p: Record<string, unknown>): string {
  const at = str(p.verifiedAt);
  if (!at) return "";
  const date = at.slice(0, 10);
  const core = str(p.coreVersion);
  const verb = p.cached === true ? "last verified" : "verified";
  return `Core integrity ${verb} ${date}${core ? ` against core ${core}` : ""} (the recorded sweep time, not a just-now check).`;
}

function fileIntegrityFindings(p: Record<string, unknown>, host: string): CapabilityFindingInput[] {
  const status = evidenceStatus(p);
  // The TRUE last-verified recency (and core version), rendered honestly wherever an integrity finding is
  // stated. A cadence-cached reading carries the prior sweep's time, never a fabricated fresh check.
  const verifiedNote = integrityVerifiedNote(p);
  if (status === "unavailable") {
    return [{ title: clip(`File-integrity coverage unavailable on ${host}`), severity: "low", recommendation: clip(`The file-integrity of ${host} could not be verified (the expected baselines could not be read), so no clean bill is implied. Underlying reason: ${str(p.error) || "the read was unavailable"}.${verifiedNote ? ` ${verifiedNote}` : ""} Restore the read and re-report. Maps to NIST SP 800-53 SI-7, ISO 27001 A.8.9, CIS Control 3.`) }];
  }
  // Modified file PATHS arrive as a string array (paths are not PII; file CONTENTS are never read).
  const modified = arr(p.modified).map(str).filter(Boolean);
  const n = modified.length || num(p.modifiedCount);
  // A clean reading produces no finding (an honest no-claim); the cadence governs WHEN a sweep runs, never
  // whether a detected mismatch is reported, so a cached clean is never re-asserted as a fresh clean here.
  if (status === "clean" || n === 0) return [];
  const checked = num(p.checkedFiles);
  const names = modified.slice(0, 10).join(", ");
  return [{
    title: clip(`File-integrity: ${n} modified core or plugin file${n === 1 ? "" : "s"} on ${host}`),
    severity: "high" as Severity,
    recommendation: clip(`${n}${checked ? ` of ${checked}` : ""} WordPress core or plugin file${n === 1 ? "" : "s"} on ${host} differ from the expected published baseline, a tamper or injection indicator${names ? `: ${names}${n > 10 ? `, +${n - 10} more` : ""}` : ""}.${verifiedNote ? ` ${verifiedNote}` : ""} Investigate the modified files (a compromise, an unauthorized edit, or a customization that bypassed updates), restore them from a clean source, and confirm the integrity baseline. Paths only are reported, never file contents. Maps to NIST SP 800-53 SI-7 (Software, Firmware and Information Integrity), ISO 27001 A.8.9, CIS Control 3.`),
  }];
}

// Windows host posture (the Windows/AD agent form factor): patch level, exposed services and the
// security-config baseline, at count and metadata level only. Never an account name, password or hash.
const WINDOWS_PATCH_LAG = 20; // at/above this many critical updates is patch lag (high)
function windowsHostPostureFindings(p: Record<string, unknown>, host: string): CapabilityFindingInput[] {
  const status = evidenceStatus(p);
  if (status === "unavailable") {
    return [{ title: clip(`Windows host posture unavailable on ${host}`), severity: "low", recommendation: clip(`The Windows security posture of ${host} could not be read, so it is not asserted secure (no clean bill implied). Underlying reason: ${str(p.error) || "the read was unavailable"}. Restore the read-only Windows agent on the host and re-report.`) }];
  }
  if (status === "clean") return [];
  const out: CapabilityFindingInput[] = [];
  const crit = num(p.criticalUpdateCount);
  if (crit > 0) {
    const lag = crit >= WINDOWS_PATCH_LAG;
    out.push({ title: clip(`${crit} critical Windows update${crit === 1 ? "" : "s"} pending on ${host}${lag ? " (patch lag)" : ""}`), severity: (lag ? "high" : "medium") as Severity, recommendation: clip(`${crit} critical Windows security update${crit === 1 ? "" : "s"}${num(p.pendingUpdateCount) ? ` (of ${num(p.pendingUpdateCount)} pending)` : ""} ${crit === 1 ? "is" : "are"} not yet applied on ${host}. Apply the updates (WSUS or Windows Update) and re-report. Control mapping: CIS Control 7 (Continuous Vulnerability Management), NIST SP 800-53 SI-2 (Flaw Remediation), ISO 27001 A.8.8.`) });
  }
  // Exposed services arrive as a string array (service:port strings, not per-account objects).
  const exposed = arr(p.exposedServices).map(str).filter(Boolean);
  const risky = exposed.filter((s) => /rdp|smb|3389|445|winrm|netbios|139/i.test(s));
  if (risky.length) {
    out.push({ title: clip(`Exposed Windows service${risky.length === 1 ? "" : "s"} on ${host}: ${risky.slice(0, 8).join(", ")}`), severity: "high", recommendation: clip(`${host} exposes ${risky.join(", ")}. Restrict RDP/SMB/WinRM to a management network or VPN, never the public internet, and require network-level authentication. Control mapping: CIS Control 4 (Secure Configuration), 12 (Network Infrastructure), NIST SP 800-53 SC-7 (Boundary Protection), AC-17.`) });
  }
  if (p.firewallEnabled === false) out.push({ title: clip(`Windows Firewall not enabled on ${host}`), severity: "high", recommendation: clip(`The Windows Firewall is not enabled on ${host}, removing host-based segmentation. Enable it on all profiles and re-report. Control mapping: CIS Control 4, NIST SP 800-53 SC-7, ISO 27001 A.8.20.`) });
  if (p.defenderEnabled === false) out.push({ title: clip(`Microsoft Defender not enabled on ${host}`), severity: "high", recommendation: clip(`The endpoint anti-malware (Microsoft Defender) is not enabled on ${host}, so the host is not asserted protected. Enable real-time protection or confirm an alternative EDR is present, and re-report. Control mapping: CIS Control 10 (Malware Defenses), NIST SP 800-53 SI-3.`) });
  if (p.uacEnabled === false) out.push({ title: clip(`User Account Control (UAC) disabled on ${host}`), severity: "medium", recommendation: clip(`UAC is disabled on ${host}, easing local privilege escalation. Re-enable UAC and re-report. Control mapping: CIS Control 4, NIST SP 800-53 AC-6, ISO 27001 A.8.2.`) });
  if (p.smbv1Enabled === true) out.push({ title: clip(`Legacy SMBv1 enabled on ${host}`), severity: "high", recommendation: clip(`The deprecated SMBv1 protocol is enabled on ${host} (the EternalBlue/WannaCry vector). Disable SMBv1 and re-report. Control mapping: CIS Control 4, NIST SP 800-53 CM-7 (Least Functionality), ISO 27001 A.8.9.`) });
  return out;
}

// Active Directory posture (the Windows/AD agent form factor): privileged-account counts, stale
// accounts, password and MFA policy, and obvious misconfigurations and risky delegation. Role,
// count and metadata only. The privileged tiers arrive as an object MAP keyed by role (value = count),
// so the payload carries no array of per-account records (the PII guard forbids those) and never a
// name, password or hash.
const AD_TIER0_SPRAWL = 10; // at/above this many tier-0 admins is privileged sprawl
function adPostureFindings(p: Record<string, unknown>, host: string): CapabilityFindingInput[] {
  const status = evidenceStatus(p);
  if (status === "unavailable") {
    return [{ title: clip(`Active Directory posture unavailable on ${host}`), severity: "low", recommendation: clip(`The Active Directory posture of ${host} could not be read, so no AD assurance is implied (no clean bill). Underlying reason: ${str(p.error) || "the read was unavailable"}. Restore the read-only Windows/AD agent on a domain controller and re-report.`) }];
  }
  if (status === "clean") return [];
  const out: CapabilityFindingInput[] = [];
  const roles = obj(p.privilegedRoles);
  const tier0 = num(roles?.["domain-admins"]) + num(roles?.["enterprise-admins"]) + num(roles?.["schema-admins"]);
  if (tier0 >= AD_TIER0_SPRAWL) {
    out.push({ title: clip(`Tier-0 Active Directory privileged-account sprawl on ${host} (${tier0} domain/enterprise/schema admins)`), severity: "high", recommendation: clip(`${tier0} accounts hold tier-0 Active Directory privilege (Domain/Enterprise/Schema Admins) on ${host}. Reduce the tier-0 membership to the minimum and use just-in-time elevation; a large standing tier-0 is the prime ransomware target. Counts and roles only; no account is identified. Control mapping: CIS Controls 5 and 6, NIST SP 800-53 AC-2/AC-6, ISO 27001 A.8.2.`) });
  }
  if (p.mfaEnforcedForPrivileged === false) {
    out.push({ title: clip(`MFA not enforced for privileged AD accounts on ${host}`), severity: "medium", recommendation: clip(`Multi-factor authentication is not enforced for privileged (tier-0) Active Directory accounts on ${host}. Enforce MFA for all admin accounts and re-report. Counts only; no account is identified. Maps to NIST SP 800-53 IA-2(1), ISO 27001 A.8.5, CIS Control 6.`) });
  }
  const pol = obj(p.passwordPolicy);
  if (pol) {
    const minLen = num(pol.minLength);
    const maxAge = num(pol.maxAgeDays);
    const weak = (minLen > 0 && minLen < 12) || maxAge > 365 || pol.complexityRequired === false;
    if (weak) out.push({ title: clip(`Weak Active Directory password policy on ${host}`), severity: "medium", recommendation: clip(`The AD domain password policy on ${host} is weak (minimum length ${minLen || "unset"}, max age ${maxAge || "unset"} days, complexity ${pol.complexityRequired === false ? "not required" : "required"}). Set a minimum length of at least 12, enable complexity, and avoid excessive max-age. Policy metadata only. Maps to NIST SP 800-53 IA-5, CIS Control 5, ISO 27001 A.8.5.`) });
  }
  const stale = num(p.staleAccountCount);
  if (stale > 0) out.push({ title: clip(`${stale} stale Active Directory account${stale === 1 ? "" : "s"} on ${host} (no logon in 90+ days)`), severity: "medium", recommendation: clip(`${stale} Active Directory account${stale === 1 ? " has" : "s have"} not logged on in over 90 days on ${host}. Disable or remove the dormant accounts to shrink the attack surface. Counts only; no account is identified. Maps to NIST SP 800-53 AC-2, CIS Control 5, ISO 27001 A.8.2.`) });
  const deleg = num(p.unconstrainedDelegationCount);
  if (deleg > 0) out.push({ title: clip(`${deleg} Active Directory account${deleg === 1 ? "" : "s"} with unconstrained Kerberos delegation on ${host} (risky delegation)`), severity: "high", recommendation: clip(`${deleg} account${deleg === 1 ? " allows" : "s allow"} unconstrained Kerberos delegation on ${host}, which a foothold can abuse to impersonate any user, including a domain admin. Replace with constrained or resource-based delegation. Counts only. Maps to NIST SP 800-53 AC-6, CIS Control 6, ISO 27001 A.8.2.`) });
  const kerb = num(p.kerberoastableCount);
  if (kerb > 0) out.push({ title: clip(`${kerb} kerberoastable Active Directory account${kerb === 1 ? "" : "s"} on ${host}`), severity: "medium", recommendation: clip(`${kerb} privileged-eligible account${kerb === 1 ? " has" : "s have"} a service principal name on ${host}, making ${kerb === 1 ? "it" : "them"} kerberoastable (offline password cracking). Use group-managed service accounts and strong, long passwords. Counts only. Maps to NIST SP 800-53 IA-5, CIS Control 5.`) });
  const rev = num(p.reversibleEncryptionCount);
  if (rev > 0) out.push({ title: clip(`${rev} Active Directory account${rev === 1 ? "" : "s"} storing passwords with reversible encryption on ${host}`), severity: "high", recommendation: clip(`${rev} account${rev === 1 ? " stores its" : "s store their"} password with reversible encryption on ${host}, which is effectively plaintext-recoverable. Disable reversible encryption and force a password reset for the affected accounts. Counts only; no password or hash is read. Maps to NIST SP 800-53 IA-5, CIS Control 3, ISO 27001 A.8.24.`) });
  // DCSync-capable accounts: directory-replication rights let a foothold pull every domain credential
  // hash, which is equivalent to Domain Admin. Counts only; never a name or hash.
  const dcsync = num(p.dcsyncCapableCount);
  if (dcsync > 0) out.push({ title: clip(`${dcsync} DCSync-capable Active Directory account${dcsync === 1 ? "" : "s"} on ${host} (directory-replication rights)`), severity: "high", recommendation: clip(`${dcsync} non-tier-0 account${dcsync === 1 ? " holds" : "s hold"} directory-replication rights (DS-Replication-Get-Changes / -All) on ${host}, which can DCSync every domain credential hash, equivalent to Domain Admin. Remove the replication rights from any account that is not a domain controller. Counts only; no account or hash is read. Maps to NIST SP 800-53 AC-6, CIS Controls 5 and 6, ISO 27001 A.8.2.`) });
  // AS-REP-roastable accounts: Kerberos pre-authentication disabled, so an AS-REP can be cracked offline.
  const asrep = num(p.asrepRoastableCount);
  if (asrep > 0) out.push({ title: clip(`${asrep} AS-REP-roastable Active Directory account${asrep === 1 ? "" : "s"} on ${host} (Kerberos pre-authentication not required)`), severity: "medium", recommendation: clip(`${asrep} account${asrep === 1 ? " has" : "s have"} Kerberos pre-authentication disabled on ${host}, exposing an AS-REP that can be cracked offline (AS-REP roasting). Re-enable pre-authentication and set strong, long passwords. Counts only. Maps to NIST SP 800-53 IA-5, CIS Control 5.`) });
  // Risky ACLs toward tier-0: non-tier-0 principals with dangerous rights over a tier-0 object can
  // escalate to Domain Admin. Counts only; never a principal name.
  const acl = num(p.riskyAclPrincipalCount);
  if (acl > 0) out.push({ title: clip(`${acl} principal${acl === 1 ? "" : "s"} with a risky ACL toward a tier-0 object on ${host}`), severity: "high", recommendation: clip(`${acl} non-tier-0 principal${acl === 1 ? " holds" : "s hold"} dangerous rights (GenericAll / WriteDACL / WriteOwner) over a tier-0 Active Directory object on ${host}, a direct privilege-escalation path toward Domain Admin. Remove the excessive rights and audit the tier-0 object ACLs. Counts only; no principal is identified. Maps to NIST SP 800-53 AC-6, CIS Control 6, ISO 27001 A.8.2.`) });
  return out;
}

// Process/execution anomaly (host-compromise S3): a webshell-pattern scan of web-writable dirs plus a
// listening-port/process snapshot matched ONLY against a conservative known-bad list (no baseline-diff, so a
// normal host reads clean, never a false "anomaly"). Reads STRING ARRAYS only (the PII guard rejects arrays
// of objects): basenames + patterns, "port N (listener)", process names. Never a full path, line or command.
function processAnomalyFindings(p: Record<string, unknown>, host: string): CapabilityFindingInput[] {
  const status = evidenceStatus(p);
  if (status === "unavailable") {
    return [{ title: clip(`Process/execution anomaly coverage unavailable on ${host}`), severity: "low", recommendation: clip(`The process and web-writable-directory state of ${host} could not be read, so no clean bill is implied. Underlying reason: ${str(p.error) || "the read was unavailable"}. Restore the agent's read and re-report. Maps to CIS Control 10 and 13, NIST SP 800-53 SI-4, ISO 27001 A.8.16.`) }];
  }
  if (status === "clean") return [];
  const out: CapabilityFindingInput[] = [];

  const webshells = arr(p.webshells).map(str).filter(Boolean);
  const wsN = webshells.length || num(p.webshellCount);
  if (wsN > 0) {
    const names = webshells.slice(0, 10).join(", ");
    out.push({
      title: clip(`Web-writable directory: ${wsN} webshell-pattern file${wsN === 1 ? "" : "s"} on ${host}`),
      severity: "high" as Severity,
      recommendation: clip(`${wsN} file${wsN === 1 ? "" : "s"} in a web-writable directory on ${host} match a webshell pattern${names ? `: ${names}${wsN > 10 ? `, +${wsN - 10} more` : ""}` : ""}, a dropped-backdoor indicator (a file the file-integrity core scan does not cover, in an upload or writable path). Isolate the host, remove the flagged files after review, and find the upload vector. Basenames and the matched pattern name only, never file contents. Maps to CIS Control 10 and 13, NIST SP 800-53 SI-3 and SI-4, ISO 27001 A.8.7.`),
    });
  }

  const badPorts = arr(p.badPorts).map(str).filter(Boolean);
  const bpN = badPorts.length || num(p.badPortCount);
  if (bpN > 0) {
    out.push({
      title: clip(`Suspicious listening port${bpN === 1 ? "" : "s"} on ${host}: ${badPorts.slice(0, 8).join(", ") || bpN}`),
      severity: "high" as Severity,
      recommendation: clip(`${bpN} listening port${bpN === 1 ? "" : "s"} on ${host} match a known command-and-control or crypto-miner listener. Investigate the process bound to each, isolate the host if confirmed, and close the port. Port numbers and listener names only. Maps to CIS Control 13, NIST SP 800-53 SI-4, ISO 27001 A.8.16.`),
    });
  }

  const badProcs = arr(p.badProcesses).map(str).filter(Boolean);
  const bprN = badProcs.length || num(p.badProcessCount);
  if (bprN > 0) {
    out.push({
      title: clip(`Suspicious process${bprN === 1 ? "" : "es"} on ${host}: ${badProcs.slice(0, 8).join(", ") || bprN}`),
      severity: "high" as Severity,
      recommendation: clip(`${bprN} running process${bprN === 1 ? "" : "es"} on ${host} match a known crypto-miner or command-and-control process name. Confirm the process, isolate the host, and remove the malware and its persistence. Process names only, never command lines. Maps to CIS Control 10 and 13, NIST SP 800-53 SI-3 and SI-4.`),
    });
  }

  return out;
}

// crowdsec community/local detections are operational signal, not a risk (parity with the estate
// crowdsec reader and isOperationalFinding), so the capability flips live for posture but raises
// no scored security finding.
const CONVERTERS: Record<string, (p: Record<string, unknown>, host: string) => CapabilityFindingInput[]> = {
  "os-patch": osPatchFindings,
  "config-posture": configPostureFindings,
  "identity-access": identityAccessFindings,
  "host-malware": hostMalwareFindings,
  "cms-inventory": cmsInventoryFindings,
  "file-integrity": fileIntegrityFindings,
  "process-anomaly": processAnomalyFindings,
  "windows-host-posture": windowsHostPostureFindings,
  "ad-posture": adPostureFindings,
};

// True for a capability whose agent evidence produces scored findings.
export function capabilityProducesFindings(capability: string): boolean {
  return capability in CONVERTERS;
}

// The findings the given capability's signed evidence payload yields for `host`. Pure and
// deterministic; the single place that maps a payload to the estate-shaped findings. Exported for
// testing.
export function agentEvidenceFindings(capability: string, payload: unknown, host: string): CapabilityFindingInput[] {
  const conv = CONVERTERS[capability];
  if (!conv) return [];
  return conv(obj(payload) ?? {}, host);
}

// Supersede the outside-in cms-scan findings for a site when fresh, authoritative inside-WordPress
// agent evidence covers it (freshest signed evidence authoritative), so a CMS component is never
// double-counted across the outside-in fingerprint and the agent inventory.
async function supersedeCmsScanForSite(orgId: string, siteId: string, proofEventId: string, now: Date): Promise<void> {
  const stale = await prisma.insight.findMany({ where: { orgId, sourceAgent: CMS_SCAN_AGENT_NAME, entityType: "site", entityId: siteId, status: { in: ["open", "acknowledged"] } }, select: { id: true } });
  for (const s of stale) {
    await prisma.insight.update({ where: { id: s.id }, data: { status: "resolved", resolvedAt: now, eventId: proofEventId, resolutionEvidence: { resolvedOn: now.toISOString(), supersededBy: "host-agent cms-inventory", note: "Superseded by the authoritative inside-WordPress component inventory reported by the host agent; the outside-in cms-scan fingerprint is no longer the authoritative source for this site." } } });
    await recordAudit({ orgId, actorType: "automation", action: "insight.superseded", entityType: "insight", entityId: s.id, after: { reason: "authoritative host-agent cms-inventory supersedes the outside-in cms-scan", proofEventId } });
  }
}
const CMS_SCAN_AGENT_NAME = "cms-scan";

// Map an agent host to one of the client's sites (for cms-inventory, so the agent's authoritative
// inventory attributes to the same site the outside-in cms-scan does). Matches on the evidence
// domain (or the host string) against the client's site domains. Null when there is no match.
async function siteForAgentHost(orgId: string, clientId: string, host: string, payload: unknown): Promise<string | null> {
  const domain = (str(obj(payload)?.domain) || host).toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/:\d+$/, "");
  if (!domain) return null;
  const sites = await prisma.site.findMany({ where: { orgId, clientId, domain: { isNot: null } }, include: { domain: true } });
  const match = sites.find((s) => s.domain?.name.toLowerCase() === domain);
  return match?.id ?? null;
}

// The HOST-ONLY capabilities whose findings attribute to the agent's host AssetRecord (the asset-model
// switch), mapped to the honest asset type. These are shipped only by the host-shell or Windows/AD agent
// (never the WordPress plugin), so the switch is unconditional. Built up one sub-phase at a time:
//   D1 host-malware, D2 os-patch (host package state), D5 windows-host-posture (a Windows host) and
//   ad-posture (a `system`, since Active Directory is a domain service rather than a single box).
const HOST_ASSET_CAPABILITIES = new Map<string, "host" | "system">([
  ["host-malware", "host"],
  ["os-patch", "host"],
  ["process-anomaly", "host"], // S3: a host-shell reader (webshell + process/port anomaly)
  ["windows-host-posture", "host"],
  ["ad-posture", "system"],
]);

// Capabilities shipped by BOTH the host-shell agent (on a real host) AND the WordPress plugin (on a
// website). They are distinguished by FORM FACTOR at attribution time: a host that resolves to a Site is
// the app-level (website) reader and keeps its prior attribution until the webapp switch; a host with no
// matching Site is the host-shell reader and attributes to the host AssetRecord.
//   D3 config-posture (host CIS posture), D4 identity-access (host privileged-account + FIM posture).
// On a website host they are the WordPress app-level reader and attribute to the WEBAPP asset (D6).
const DUAL_HOST_OR_WEBAPP_CAPABILITIES = new Set<string>(["config-posture", "identity-access"]);

// The WordPress-plugin-only APP-LEVEL capabilities: they are always on a website, so they attribute to the
// webapp AssetRecord (the website asset linked to the site's Site). file-integrity is WP-only (no host-shell
// equivalent). cms-inventory is deliberately NOT here: it keeps its Site attribution and outside-in
// supersede unchanged.
const WEBAPP_CAPABILITIES = new Set<string>(["file-integrity"]);

// Re-home a capability's findings (for one sourceAgent = capability + host) from a prior attribution to the
// new one, by UPDATING the same rows. Preserves the finding id, text, severity and history, so the move is
// byte-identical and never doubles. Idempotent: once moved, the from-key query matches nothing. A no-op
// when the attribution is unchanged.
async function rehomeCapabilityFindings(
  orgId: string,
  sourceAgent: string,
  from: { entityType: string; entityId: string },
  to: { entityType: string; entityId: string }
): Promise<void> {
  if (from.entityType === to.entityType && from.entityId === to.entityId) return;
  await prisma.insight.updateMany({
    where: { orgId, sourceAgent, entityType: from.entityType, entityId: from.entityId },
    data: { entityType: to.entityType, entityId: to.entityId },
  });
}

// Turn the latest signed evidence for (client, host, capability) into scored findings in the
// unified set. Called after each successful ingest. The estate owned-asset path (clientId null)
// produces NO agent findings, preserving the estate's direct-read Layer 2 behaviour and avoiding
// any double-count. Returns the reconcile counts (or null when nothing was produced).
export async function reconcileAgentEvidenceFindings(
  orgId: string,
  input: { clientId: string | null; host: string; capability: string; payload: unknown },
  opts: { now?: Date; dispatch?: DispatchFn } = {}
): Promise<{ created: number; kept: number; resolved: number } | null> {
  const now = opts.now ?? new Date();
  if (!input.clientId) return null; // estate owned-asset: direct reads stay authoritative
  if (!capabilityProducesFindings(input.capability)) return null; // crowdsec etc: posture only

  const findings = agentEvidenceFindings(input.capability, input.payload, input.host);
  // scanRan is true only when the reader actually read (clean or found). An unavailable or stale
  // read never resolves a prior finding (no fabricated clean); a stale/unavailable read still
  // records its honest coverage-gap finding.
  const status = evidenceStatus(input.payload);
  const scanRan = status === "clean" || status === "found";

  // Attribution: cms-inventory attaches to the matching site (so it supersedes the outside-in cms-scan for
  // that site); a HOST-ASSET capability attaches to the agent's host AssetRecord (the asset-centric switch,
  // built one capability at a time); every other capability still attaches to the client. A finding's
  // text, severity, recommendation and control mapping are identical regardless of attribution; only the
  // home moves. The client still sees an asset-record finding (insightsForClient includes its own assets).
  let entityType = "client";
  let entityId = input.clientId;
  let siteId: string | null = null;
  if (input.capability === "cms-inventory") {
    siteId = await siteForAgentHost(orgId, input.clientId, input.host, input.payload);
    if (siteId) {
      entityType = "site";
      entityId = siteId;
    }
  } else if (HOST_ASSET_CAPABILITIES.has(input.capability)) {
    entityType = "asset-record";
    entityId = await resolveHostAsset(orgId, input.clientId, input.host, { type: HOST_ASSET_CAPABILITIES.get(input.capability) });
  } else if (DUAL_HOST_OR_WEBAPP_CAPABILITIES.has(input.capability)) {
    // Form-factor split: a host-shell host (no matching Site) attributes to the host AssetRecord; a website
    // host (the WordPress app-level reader) attributes to the webapp AssetRecord (the website asset).
    const matchedSite = await siteForAgentHost(orgId, input.clientId, input.host, input.payload);
    entityType = "asset-record";
    entityId = matchedSite ? await resolveWebappAsset(orgId, matchedSite) : await resolveHostAsset(orgId, input.clientId, input.host);
  } else if (WEBAPP_CAPABILITIES.has(input.capability)) {
    // WordPress-only app-level capability (file-integrity): attribute to the webapp AssetRecord for its
    // site. Honest fallback: with no matching Site there is no webapp to attribute to, so it stays on the
    // client (the read still surfaces, never fabricated onto the wrong asset).
    const matchedSite = await siteForAgentHost(orgId, input.clientId, input.host, input.payload);
    if (matchedSite) {
      entityType = "asset-record";
      entityId = await resolveWebappAsset(orgId, matchedSite);
    }
  }

  // The asset-model transition: re-home any prior findings for this (capability, host) from the previous
  // client attribution to the new one. The SAME finding rows are updated (id, text, severity and history
  // preserved), so it is byte-identical and never doubles; idempotent (once moved, the old-key query
  // matches nothing). A capability still attributed to the client is a no-op.
  await rehomeCapabilityFindings(orgId, agentFindingSource(input.capability, input.host), { entityType: "client", entityId: input.clientId }, { entityType, entityId });

  const ev = await recordEvent({
    orgId,
    source: agentFindingSource(input.capability, input.host),
    type: "host-agent.capability.derived",
    severity: "info",
    entityType,
    entityId,
    payload: { capability: input.capability, host: input.host, status, findingCount: findings.length, clientId: input.clientId },
  });

  const result = await reconcileCapabilityFindings(
    orgId,
    { sourceAgent: agentFindingSource(input.capability, input.host), entityType, entityId },
    { scanRan, findings, scanEventId: ev.id, now }
  );

  // Freshest signed evidence authoritative: a real cms-inventory read supersedes the outside-in
  // cms-scan findings for the same site so the CMS posture is a single set, never doubled.
  if (input.capability === "cms-inventory" && siteId && scanRan) {
    await supersedeCmsScanForSite(orgId, siteId, ev.id, now);
  }

  // S4: notify on a REAL found host compromise (file-integrity/host-malware/process-anomaly, found +
  // high/critical). The double honesty gate lives in maybeAlertHostCompromise: an unavailable/stale/low
  // coverage-gap finding never alerts. Deduped per (capability, host) so it fires once, not per heartbeat.
  const client = await prisma.client.findUnique({ where: { id: input.clientId }, select: { name: true } });
  await maybeAlertHostCompromise(orgId, { clientId: input.clientId, host: input.host, capability: input.capability, status, findings, clientName: client?.name ?? null }, { dispatch: opts.dispatch });

  return result;
}
