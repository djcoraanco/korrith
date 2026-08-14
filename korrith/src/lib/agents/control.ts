import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";
import { agents, isBuiltinAgent } from "@/lib/agents/registry";
import { vulnScanState } from "@/lib/agents/vuln-scan";
import { secretScanState } from "@/lib/agents/secret-scan";
import { sbomState, sbomSurfaceState } from "@/lib/agents/sbom";
import { sastState } from "@/lib/agents/sast";
import { configPostureState } from "@/lib/agents/config-posture";
import { cloudPostureForScope, CLOUD_AUTHORIZATION_NOTE } from "@/lib/agents/cloud-posture";
import { crowdsecState } from "@/lib/agents/crowdsec";
import { backupVerifyState } from "@/lib/agents/backup-verify";
import { identityAccessState } from "@/lib/agents/identity-access";
import { quantumReadinessForScope } from "@/lib/crypto-probe";
import { cryptoInventoryForScope } from "@/lib/agents/crypto-inventory";
import { osPatchState } from "@/lib/agents/os-patch";
import { hostMalwareState } from "@/lib/agents/host-malware";
import { infostealerState } from "@/lib/agents/infostealer-artifacts";
import { cmsScanForScope } from "@/lib/agents/cms-scan";
import { supplyChainForScope } from "@/lib/agents/supply-chain";
import { nucleiScanForScope } from "@/lib/agents/nuclei-scan";
import { edgeDeviceScanForScope } from "@/lib/agents/edge-device-scan";
import { discoveredAssetsForScope } from "@/lib/agents/attack-surface-discovery";
import { breachExposureForScope } from "@/lib/agents/breach-exposure";
import { deprecatedProtocolsForScope } from "@/lib/agents/deprecated-protocol-scan";
import { apiSecurityForScope } from "@/lib/agents/api-security-scan";
import { brandImpersonationForScope } from "@/lib/agents/brand-impersonation-scan";
import { exploitedNowCoverage } from "@/lib/agents/exploited-now";
import { exploitabilityTriageCoverage } from "@/lib/agents/exploitability-triage";
import { breachDataValidationCoverage } from "@/lib/agents/breach-data-validation";
import { incidentReportingCoverage } from "@/lib/agents/incident-reporting-readiness";
import { identityAttackCoverage } from "@/lib/agents/identity-attack-validation";
import { adAttackCoverage } from "@/lib/agents/ad-attack-paths";
import { ransomwareReadinessCoverage } from "@/lib/agents/ransomware-readiness";
import { aiBomState } from "@/lib/agents/ai-bom";
import { hostAgentCapabilityStatesForClient, type HostAgentCapState } from "@/lib/agents/host-agent";
import type { ActiveScope } from "@/lib/profile";
import type { AgentDefinition } from "@prisma/client";

/*
 * The agents control layer. One honest source of truth for the agents console:
 * it merges the built-in agents registered in code with the custom agent
 * definitions stored on the spine, folds in the persisted enabled state, the
 * real last-run time from the audit log, and a next-run time derived from the
 * cadence. Nothing here is fabricated: a field with no real value is returned as
 * null and rendered as an explicit honest state by the page.
 */

export type AgentStatus = "scheduled" | "idle" | "paused";

export type InternalAgentView = {
  agentId: string;
  name: string;
  kind: "builtin" | "custom";
  watches: string;
  cadenceMinutes: number;
  enabled: boolean;
  lastRunAt: Date | null;
  nextRunAt: Date | null;
  status: AgentStatus;
  isArgus: boolean;
  // A scaffold is a custom agent with no capability logic yet: its executor only
  // emits a heartbeat (src/lib/agents/custom.ts). The console must read it as a
  // heartbeat, never as a finished capability run, so the row renders an honest
  // scaffold state instead of a builtin-style last-run/next-run.
  isScaffold: boolean;
};

// Built-in cadence and metadata always come from code, so toggling a built-in
// never changes the cadence the console shows.
function builtinView(id: string) {
  const a = agents[id];
  return { name: a.label, watches: a.watches ?? "not specified", cadenceMinutes: a.cadenceMinutes };
}

function statusOf(enabled: boolean, lastRunAt: Date | null): AgentStatus {
  if (!enabled) return "paused";
  return lastRunAt ? "scheduled" : "idle";
}

// The real last-run time per agent for an org, from the immutable audit log.
async function lastRunByAgent(orgId: string): Promise<Map<string, Date>> {
  const rows = await prisma.auditEvent.groupBy({
    by: ["entityId"],
    where: { orgId, entityType: "agent", action: "agent.ran" },
    _max: { createdAt: true },
  });
  const map = new Map<string, Date>();
  for (const r of rows) if (r._max.createdAt) map.set(r.entityId, r._max.createdAt);
  return map;
}

export async function listInternalAgents(orgId: string): Promise<InternalAgentView[]> {
  const [defs, lastRuns] = await Promise.all([
    prisma.agentDefinition.findMany({ where: { orgId } }),
    lastRunByAgent(orgId),
  ]);
  const defById = new Map<string, AgentDefinition>(defs.map((d) => [d.agentId, d]));

  const views: InternalAgentView[] = [];

  // Built-ins, in code order.
  for (const id of Object.keys(agents)) {
    const meta = builtinView(id);
    const def = defById.get(id);
    const enabled = def ? def.enabled : true;
    const lastRunAt = lastRuns.get(id) ?? null;
    views.push({
      agentId: id,
      name: meta.name,
      kind: "builtin",
      watches: meta.watches,
      cadenceMinutes: meta.cadenceMinutes,
      enabled,
      lastRunAt,
      nextRunAt: enabled && lastRunAt ? new Date(lastRunAt.getTime() + meta.cadenceMinutes * 60_000) : null,
      status: statusOf(enabled, lastRunAt),
      isArgus: id === "argus-core",
      isScaffold: false,
    });
  }

  // Custom agents from the spine.
  for (const def of defs) {
    if (def.kind !== "custom") continue;
    const lastRunAt = lastRuns.get(def.agentId) ?? null;
    views.push({
      agentId: def.agentId,
      name: def.name,
      kind: "custom",
      watches: def.target ?? def.description ?? "not specified",
      cadenceMinutes: def.cadenceMinutes,
      enabled: def.enabled,
      lastRunAt,
      nextRunAt:
        def.enabled && lastRunAt ? new Date(lastRunAt.getTime() + def.cadenceMinutes * 60_000) : null,
      status: statusOf(def.enabled, lastRunAt),
      isArgus: false,
      // Custom agents have no capability logic yet (heartbeat-only executor), so
      // they are scaffolds and the console renders them honestly as such.
      isScaffold: true,
    });
  }

  return views;
}

// Persist the enabled state for an agent. Built-ins get a row that overrides the
// code default; custom agents update their own row. Audited.
export async function setAgentEnabled(
  orgId: string,
  agentId: string,
  enabled: boolean,
  actorId?: string | null
): Promise<void> {
  if (isBuiltinAgent(agentId)) {
    const meta = builtinView(agentId);
    await prisma.agentDefinition.upsert({
      where: { orgId_agentId: { orgId, agentId } },
      create: {
        orgId,
        agentId,
        kind: "builtin",
        name: meta.name,
        cadenceMinutes: meta.cadenceMinutes,
        enabled,
      },
      update: { enabled },
    });
  } else {
    await prisma.agentDefinition.updateMany({
      where: { orgId, agentId, kind: "custom" },
      data: { enabled },
    });
  }
  await recordAudit({
    orgId,
    actorType: "user",
    actorId: actorId ?? null,
    action: enabled ? "agent.enabled" : "agent.disabled",
    entityType: "agent",
    entityId: agentId,
    after: { enabled },
  });
}

function slugify(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);
}

export type NewCustomAgent = {
  name: string;
  description?: string | null;
  target?: string | null;
  cadenceMinutes: number;
  createdBy?: string | null;
};

// Create a custom agent definition on the spine. The id is namespaced so it can
// never collide with a built-in. Returns the new agent id.
export async function createCustomAgent(orgId: string, input: NewCustomAgent): Promise<string> {
  const base = slugify(input.name) || "agent";
  let agentId = `custom-${base}`;
  // Ensure uniqueness within the org without trusting a single guess.
  for (let n = 2; ; n++) {
    const clash = await prisma.agentDefinition.findUnique({
      where: { orgId_agentId: { orgId, agentId } },
    });
    if (!clash) break;
    agentId = `custom-${base}-${n}`;
  }

  const cadence = Math.max(5, Math.min(100_000, Math.round(input.cadenceMinutes)));
  await prisma.agentDefinition.create({
    data: {
      orgId,
      agentId,
      kind: "custom",
      name: input.name.slice(0, 80),
      description: input.description?.slice(0, 400) || null,
      target: input.target?.slice(0, 200) || null,
      cadenceMinutes: cadence,
      enabled: true,
      createdBy: input.createdBy ?? null,
    },
  });
  await recordAudit({
    orgId,
    actorType: "user",
    actorId: input.createdBy ?? null,
    action: "agent.created",
    entityType: "agent",
    entityId: agentId,
    after: { name: input.name, target: input.target ?? null, cadenceMinutes: cadence },
  });
  return agentId;
}

// Raised when a delete targets a protected agent (a builtin, or a non-custom /
// absent definition). Builtins are core capability agents and are never deletable.
export class ProtectedAgentError extends Error {
  constructor(agentId: string) {
    super(`agent ${agentId} cannot be deleted`);
    this.name = "ProtectedAgentError";
  }
}

// Delete a custom agent. Builtins are protected SERVER-SIDE: a delete targeting a
// builtin (or a non-custom / absent definition) is refused, not silently ignored,
// so hiding the UI control is not the only guard. On a valid custom target it
// removes the registration from the spine (which is what scheduledAgents reads, so
// the scheduler can no longer tick it), cleans up the heartbeat trail it emitted
// (its agent.heartbeat events) so no ghost record lingers, and records an
// agent.deleted entry in the immutable audit log. The "N of N enabled / M custom"
// counts are derived from the definitions, so they correct themselves once the row
// is gone.
export async function deleteCustomAgent(orgId: string, agentId: string, actorId?: string | null): Promise<void> {
  if (isBuiltinAgent(agentId)) throw new ProtectedAgentError(agentId);
  const def = await prisma.agentDefinition.findUnique({ where: { orgId_agentId: { orgId, agentId } } });
  if (!def || def.kind !== "custom") throw new ProtectedAgentError(agentId);

  await prisma.agentDefinition.delete({ where: { orgId_agentId: { orgId, agentId } } });
  // The custom executor emits agent.heartbeat events keyed by the agent id; remove
  // them so the scheduler and the activity stream carry no ghost heartbeat.
  await prisma.event.deleteMany({ where: { orgId, source: agentId, type: "agent.heartbeat" } });
  await recordAudit({
    orgId,
    actorType: "user",
    actorId: actorId ?? null,
    action: "agent.deleted",
    entityType: "agent",
    entityId: agentId,
    before: { name: def.name, kind: def.kind, cadenceMinutes: def.cadenceMinutes },
  });
}

export type ScheduledAgent = {
  agentId: string;
  cadenceMinutes: number;
  lastRunAt: Date | null;
  dueAt: Date | null;
};

// The set of agents the scheduler should run: every built-in (run-level enable
// state is enforced per org) plus each custom agent enabled in at least one org,
// at its tightest cadence. Each carries its real last-run time (most recent run
// across all orgs, from the audit log) and a derived dueAt, so a cron tick can
// dispatch only those that are due. Used by the worker and the tick.
export async function scheduledAgents(): Promise<ScheduledAgent[]> {
  const builtins = Object.values(agents).map((a) => ({
    agentId: a.id,
    cadenceMinutes: a.cadenceMinutes,
  }));
  const rows = await prisma.agentDefinition.findMany({
    where: { kind: "custom", enabled: true },
    select: { agentId: true, cadenceMinutes: true },
  });
  const byId = new Map<string, number>();
  for (const r of rows) {
    const prev = byId.get(r.agentId);
    byId.set(r.agentId, prev == null ? r.cadenceMinutes : Math.min(prev, r.cadenceMinutes));
  }
  const merged = [
    ...builtins,
    ...[...byId].map(([agentId, cadenceMinutes]) => ({ agentId, cadenceMinutes })),
  ];

  // Most recent run per agent across every org, from the immutable audit log.
  const runRows = await prisma.auditEvent.groupBy({
    by: ["entityId"],
    where: { entityType: "agent", action: "agent.ran" },
    _max: { createdAt: true },
  });
  const lastById = new Map<string, Date>();
  for (const r of runRows) if (r._max.createdAt) lastById.set(r.entityId, r._max.createdAt);

  return merged.map((m) => {
    const lastRunAt = lastById.get(m.agentId) ?? null;
    const dueAt = lastRunAt ? new Date(lastRunAt.getTime() + m.cadenceMinutes * 60_000) : null;
    return { agentId: m.agentId, cadenceMinutes: m.cadenceMinutes, lastRunAt, dueAt };
  });
}

// ---- External agent catalog -------------------------------------------------
// A roadmap of connectable capability agents. Each carries its true state. None
// are built yet, so all are coming soon: we never present an unbuilt capability
// as running or available to enable. When one ships, its state changes here.

// "incomplete" = the capability did not complete in the LATEST sweep (it timed out or errored and was
// fail-soft), distinct from covered (live/clean), unavailable (could not run / not configured) and
// not-applicable. It is honest: a client must never mistake an incomplete sweep for a clean one.
export type ExternalAgentState = "enabled" | "available" | "coming-soon" | "live" | "unavailable" | "not-applicable" | "incomplete";

export type ExternalAgent = {
  id: string;
  name: string;
  watches: string;
  via?: string;
  state: ExternalAgentState;
  note?: string;
};

export const externalCatalog: ExternalAgent[] = [
  // header-scan and the TLS posture check are now live as the internal
  // site-posture agent, so they are no longer in the coming-soon catalog.
  { id: "vuln-scan", name: "vuln-scan", watches: "known CVEs in services and images", via: "Trivy and Nuclei", state: "coming-soon" },
  { id: "crypto-probe", name: "crypto-probe", watches: "TLS ciphers and certificate posture for quantum readiness", state: "coming-soon" },
  { id: "backup-verify", name: "backup-verify", watches: "off-box backups restore cleanly into a scratch database", state: "coming-soon" },
  { id: "crowdsec", name: "crowdsec", watches: "runtime intrusion signals on the host", via: "CrowdSec", state: "coming-soon" },
  { id: "secret-scan", name: "secret-scan", watches: "exposed secrets and keys across repositories and configs", state: "coming-soon" },
  { id: "sbom", name: "sbom", watches: "software bill of materials and VEX status across the estate's own components", via: "Trivy (CycloneDX)", state: "coming-soon" },
  { id: "sast", name: "sast", watches: "security bugs in the estate's own source code (injection, unsafe patterns)", via: "Semgrep (vendored offline ruleset)", state: "coming-soon" },
  { id: "config-posture", name: "config-posture", watches: "host, container and OS configuration against CIS Benchmarks", via: "Trivy (misconfiguration)", state: "coming-soon" },
  { id: "cloud-posture", name: "cloud-posture", watches: "cloud account configuration against CIS cloud foundations: public storage, over-permissive IAM, internet-open security groups, unencrypted storage, disabled logging, public databases and machine images. Read-only assessment via an authorized read-only role (AWS first; Azure and GCP are drop-in providers); owned-first, a client cloud requires the client's authorization", via: "read-only cloud provider (AWS read-only role; injectable, honest-unavailable until wired)", state: "coming-soon" },
  { id: "identity-access", name: "identity-access", watches: "privileged accounts, MFA posture, new-admin and file-integrity compromise indicators, deepened with identity-and-session posture: token and session hygiene (long-lived/over-scoped/unrotated tokens, session lifetime, at metadata level), third-party OAuth app risk (high-risk scopes, stale grants, via an injectable IdP connector that reads honest-unavailable until wired), service-account sprawl (interactive-login, over-privileged, stale, at role/count level), and stale and over-privileged accounts (dormant by last-login, privilege creep). Role/count/metadata only, never a name, email, token value or secret; surfaces and feeds the exposure graph and the gated identity-attack validation but moves no posture score", state: "coming-soon" },
  { id: "crypto-inventory", name: "crypto-inventory", watches: "consolidated cryptographic inventory: transport, certificates and keys, primitives, quantum exposure", state: "coming-soon" },
  { id: "os-patch", name: "os-patch", watches: "OS package patch posture on the deployed container image (available security updates)", via: "Trivy (image)", state: "coming-soon" },
  { id: "host-malware", name: "host-malware", watches: "malware-defence posture of the host from a scheduled ClamAV scan (infected files, signature freshness, scan recency)", via: "ClamAV scan evidence (read-only)", state: "coming-soon" },
  { id: "infostealer-artifacts", name: "infostealer-artifacts", watches: "infostealer and credential-theft ARTIFACTS on the host (an active thief on the box): documented stealer-family signatures and drop paths, browser credential-store and cookie-store access, stealer-log staging files, and credential-harvest persistence, composed with ClamAV / file-integrity / crowdsec / secret-scan for corroboration. Distinct from breach-exposure (the outside-in corpus lookup). A confidence model marks a known-signature or corroborated artifact confirmed and a single weak indicator detected-not-confirmed; it reports the artifact, IOC, signature and basename only, never any harvested credential content. Estate live where the host signals are readable, roadmap for a client until the agent is installed, honest-unavailable where the deep-check hooks are not yet wired", via: "host agent deep-check evidence (read-only JSON); composes ClamAV / file-integrity / crowdsec / secret-scan", state: "coming-soon" },
  { id: "cms-scan", name: "cms-scan", watches: "outdated and known-vulnerable CMS components (WordPress core, plugins and themes) detected outside-in on a domain", via: "outside-in fingerprint + WordPress.org (and an optional vuln DB)", state: "coming-soon" },
  { id: "supply-chain", name: "supply-chain", watches: "third-party and payment scripts loaded by a domain's pages (Magecart-class skimming): missing Subresource Integrity, known-bad origins, and script-set drift since the last sweep", via: "outside-in page fetch + script inventory (optional known-bad list)", state: "coming-soon" },
  { id: "nuclei-scan", name: "nuclei-scan", watches: "passive web templates against a domain (exposed admin/login panels, default install pages, exposed config and backup files, version-CVE fingerprints, security.txt): observe-only, never exploit", via: "curated passive Nuclei template set (vendored)", state: "coming-soon" },
  { id: "edge-device-scan", name: "edge-device-scan", watches: "internet-facing edge appliances, VPN gateways and firewalls fingerprinted outside-in (Fortinet, Palo Alto GlobalProtect, Citrix NetScaler, Ivanti, Cisco ASA, SonicWall, Check Point), with a known-exploited-firmware flag by correlating the fingerprint against the CISA KEV catalog: observe-only, never exploit or log in", via: "outside-in login-portal, header and TLS-cert fingerprint + CISA KEV vendor/product correlation", state: "coming-soon" },
  { id: "attack-surface-discovery", name: "attack-surface-discovery", watches: "a client's full external footprint beyond the domains they declared (subdomains and related hosts) from certificate-transparency and DNS, flagging NEW assets over time (shadow IT and attack-surface drift): a discovered asset is a CANDIDATE, never auto-scanned or scored until ownership is verified", via: "outside-in certificate-transparency + passive/apex DNS discovery (observe-only)", state: "coming-soon" },
  { id: "breach-exposure", name: "breach-exposure", watches: "a client's own verified domains and corporate email-addresses for exposure in breach corpora and infostealer/stealer logs, surfacing confirmed exposures as rotate-now findings: the exposure is reported, never the secret (only a fingerprint plus metadata is kept). Reads honest-unavailable until a breach-intel subprocessor is contracted and wired at the deploy boundary", via: "injectable breach-intel provider (subprocessor wired at deploy; benign no-op default)", state: "coming-soon" },
  { id: "deprecated-protocol-scan", name: "deprecated-protocol-scan", watches: "exposure of deprecated and insecure protocols on internet-facing services (legacy TLS 1.0/1.1 and SSLv3, SSHv1, SMBv1, IKEv1, cleartext Telnet/FTP/POP3/IMAP/HTTP, exposed RDP) read outside-in from the TLS posture and the exposed-service/port set, with a known-exploited overlay where the protocol maps to a CISA KEV entry: observe-only, never exploit", via: "outside-in TLS-handshake and service-banner protocol detection + CISA KEV correlation", state: "coming-soon" },
  { id: "api-security-scan", name: "api-security-scan", watches: "a client's internet-facing API surface discovered outside-in (common bases like /api and /graphql, exposed Swagger/OpenAPI specs, GraphQL introspection), flagging exposure and misconfiguration (unauthenticated endpoints, exposed API docs/schema, permissive CORS, missing transport security, exposed API keys): observe-only discovery and unauthenticated checks, never an auth bypass or exploit. The active auth/BOLA/IDOR validation is a separate gated Layer 3 item, propose-only here", via: "outside-in API discovery + unauthenticated exposure checks (active auth/BOLA validation is gated Layer 3, propose-only)", state: "coming-soon" },
  { id: "brand-impersonation-scan", name: "brand-impersonation-scan", watches: "domains impersonating a client's brand (typosquats, homoglyph and combosquat lookalikes, active impersonation sites): candidates are generated algorithmically and free, and only a REAL lookalike (one that resolves, has a certificate in CT, or is registered) is flagged. An external-threat dimension: it surfaces and alerts but does not move the own-surface posture score. Observe-only, never attacks a lookalike", via: "free algorithmic generation + DNS/certificate-transparency confirmation + injectable WHOIS enrichment (observe-only)", state: "coming-soon" },
  { id: "exploited-now", name: "exploited-now", watches: "findings whose vulnerability is being actively exploited RIGHT NOW, floated to the top by composing the CISA KEV confirmed-exploited signal, the FIRST.org EPSS imminent-exploitation probability, the active-exploitation security-news match, and an injectable live-exploitation-telemetry feed. Reprioritization ONLY: it never moves the posture score or any severity. EPSS and live telemetry read honest-unavailable until wired at deploy", via: "composed KEV + EPSS + active-exploitation news + injectable live-exploitation telemetry (reprioritization only)", state: "coming-soon" },
  { id: "exploitability-triage", name: "exploitability-triage", watches: "the unified, proven-exploitability-first ranking across code, runtime and external findings: it composes Layer 3 validation (proven exploitable), the exposure graph (internet-reachable), KEV / exploited-now (actively exploited), and the SCA reachability context (reachable-in-code), wiring code-security findings into the attack graph ONLY where a real reachability link exists. A priority overlay only: it moves no posture score and no severity, and never claims exploitability without Layer 3 proof", via: "composed Layer 3 validation + exposure graph + KEV/exploited-now + SCA reachability (priority overlay only)", state: "coming-soon" },
  { id: "breach-data-validation", name: "breach-data-validation", watches: "a leaked credential surfaced by breach-exposure, GATED, validated through the existing credential-validation Layer 3 cage to test whether it is still accepted on the client's AUTHORIZED login. Argus proposes; the gated, lockout-aware engine executes only on an active authorization (DENIED otherwise). The plaintext is received transiently and NEVER persisted (only the fingerprint and accepted-or-not); accepted promotes to a proven exposed-credential finding, not-accepted means stale", via: "breach-exposure (source) + the gated credential-validation validator (cage); injected engine, never runs in the repo", state: "coming-soon" },
  { id: "incident-reporting-readiness", name: "incident-reporting-readiness", watches: "a CIRCIA and federal Executive-Order incident-reporting-obligation READINESS lens computed from REAL Layer 3-validated findings: which would implicate a CIRCIA covered-entity report (72 hours) or ransom-payment report (24 hours), or an EO obligation, and the clock. A readiness lens only, NOT a legal determination, NOT legal advice, and NOT an assertion that a reportable incident occurred; honest-unknown until the per-client covered-entity flag is set, not-applicable where no obligation is implicated. It moves no posture score", via: "composed Phase 6 validated-exposure assurance ledger + the per-client covered-entity flag (readiness lens, never a legal determination)", state: "coming-soon" },
  { id: "identity-attack-validation", name: "identity-attack-validation", watches: "gated validation of the IDENTITY attack paths Korrith surfaces (MFA-not-enforced, privileged accounts, session/token, new-admin): an identity attack path is PROPOSED for a gated, hop-by-hop validation through the existing attack-path and credential validators (each hop individually gated, lockout-aware, fingerprint-only, non-destructive, benign-proof-only), confirmed traversable ONLY when every hop validates. Propose-only; the gated engine executes only on an active authorization (DENIED otherwise); no offensive primitive in the repo", via: "exposure-graph identity paths + the existing attack-path and credential validators (composed; propose-only here)", state: "coming-soon" },
  { id: "ransomware-readiness", name: "ransomware-readiness", watches: "safe ransomware-scenario simulation: it validates that the ransomware IMPACT PATH exists (the modern exfil-plus-extortion playbook, an exfil path reachable and the endpoint-defence killable) by composing the Phase 5 adversary-emulation engine and the documented ransomware and extortion operator mapping, emulating the attack kill-chain UP TO BUT NEVER INCLUDING any destructive, encryption or exfil action. There is NO ransomware, encryption, exfiltration or destruction primitive in the repo and NO 'real' mode: it proves the path with benign markers only, every marker cleaned up. Argus proposes technique references only; the gated, staging-only, kill-switched engine executes per-step benign-proof-only and STOPS at the destructive boundary. The proof, never the act", via: "Phase 5 adversary-emulation engine + documented ransomware operator mapping (composed; propose-only here, executes only gated and staging-only, benign-proof-only, stops at the destructive boundary)", state: "coming-soon" },
  { id: "ai-bom", name: "ai-bom", watches: "the estate's own AI surface: exposed LLM/provider API keys (redacted), exposed model/inference endpoints, over-privileged AI service accounts, and an AI bill of materials (CycloneDX ML-BOM) alongside the SBOM", via: "secret-scan + config-posture AI extension (host-internal)", state: "coming-soon" },
  { id: "windows-host-posture", name: "windows-host-posture", watches: "a Windows host security posture from the read-only Windows/AD host agent: patch level (pending and critical updates), exposed services (RDP/SMB), and the security-config baseline (Defender, firewall, UAC, SMBv1). Counts and metadata only, never an account name, password or hash. Primarily a CLIENT capability (the estate is Linux); roadmap until a Windows/AD agent is enrolled and posting fresh signed evidence", via: "Windows/AD host agent (read-only, outbound-only, scope-bound, signed evidence)", state: "coming-soon" },
  { id: "ad-posture", name: "ad-posture", watches: "an Active Directory posture from the read-only Windows/AD host agent: privileged AD account counts (tier-0 admins), stale accounts, password and MFA policy, and obvious AD misconfigurations and risky delegation (unconstrained delegation, kerberoastable accounts, reversible encryption). Role, count and metadata only, never an account name, password or hash. Primarily a CLIENT capability; roadmap until a Windows/AD agent is enrolled and posting fresh signed evidence", via: "Windows/AD host agent (read-only, outbound-only, scope-bound, signed evidence)", state: "coming-soon" },
  { id: "ad-attack-paths", name: "ad-attack-paths", watches: "Active Directory privilege-escalation EXPOSURE toward Domain Admin, computed from the read-only Windows/AD agent's signed AD evidence: kerberoasting and AS-REP exposure, risky Kerberos delegation, DCSync-capable accounts, risky ACLs toward tier-0, reversible-encryption credentials, and tier-0 sprawl. A Layer 2 ASSESSMENT at role/count/metadata only (never an account name, password or hash); it asserts nothing is exploited and moves no score. PROVING a path is gated Layer 3, propose-only: Argus proposes a path over confirmed AD footholds and the existing attack-path cage executes it hop-by-hop, each hop individually gated (DENIED without an active authorization), benign-proof-only; a path is never asserted exploited without a validated hop. Primarily a CLIENT capability (the estate is Linux: not-applicable); roadmap until a Windows/AD agent is enrolled and posting fresh signed evidence", via: "ad-posture signed evidence (assessment) + the existing attack-path cage (gated Layer 3 validation, propose-only)", state: "coming-soon" },
];

// The external catalog rendered at its true, scope-aware state. vuln-scan (SCA)
// and secret-scan are the live Layer 2 capabilities: each runs on the estate's own
// software only. For the estate each reads its honest last-scan state, never
// conflating clean with failed: a successful scan (found, or genuinely clean) reads
// "live"; a scan that could not run reads "unavailable" (not a clean bill, not
// live); before any scan it is "available". The installable client-host agent is
// not built, so for a client both stay roadmap (coming soon) and are never surfaced
// as live; a client never sees their findings. Every other catalog entry is
// unchanged.
// A host-gated capability's state for a CLIENT: roadmap until an agent is enrolled for
// the client, then live on fresh signed evidence, or unavailable (never clean) when the
// enrolled agent has gone silent past the freshness window. The single honest source for
// every host-internal capability's client state, so the per-client parity guard holds
// (no agent => roadmap) and nothing is ever a fabricated live read.
function clientHostGated(a: ExternalAgent, agentCaps: Map<string, HostAgentCapState>): ExternalAgent {
  const m = agentCaps.get(a.id);
  if (!m) return { ...a, state: "coming-soon", via: undefined, note: "installable client-host agent: roadmap" };
  return { ...a, state: m.state, via: "client host agent (signed evidence)", note: m.note };
}

export async function externalAgentsForScope(
  orgId: string,
  scope: ActiveScope
): Promise<ExternalAgent[]> {
  const [vulnState, secretState, crowdsecSt, backupSt, sbomSt, sastSt, configSt, identitySt, osPatchSt, malwareSt, aiBomSt, infostealerSt] =
    scope.kind === "estate"
      ? await Promise.all([vulnScanState(orgId), secretScanState(orgId), crowdsecState(orgId), backupVerifyState(orgId), sbomState(orgId), sastState(orgId), configPostureState(orgId), identityAccessState(orgId), osPatchState(orgId), hostMalwareState(orgId), aiBomState(orgId), infostealerState(orgId)])
      : [null, null, null, null, null, null, null, null, null, null, null, null];
  // crypto-probe is a Layer 1 outside-in readout, LIVE in BOTH profiles (it reads
  // the transport data already collected per domain), not estate-only.
  const cryptoQr = await quantumReadinessForScope(orgId, scope);
  // crypto-inventory is the Layer 2 deepening: its outside-in sections (transport,
  // certs/keys, quantum) are LIVE on both profiles; only the host-internal primitives
  // section is estate-read / client-roadmap, so the capability is live (not roadmap)
  // on a client, like crypto-probe.
  const cryptoInv = await cryptoInventoryForScope(orgId, scope);
  // cms-scan is OUTSIDE-IN: it reads only the public homepage of the scope's domains, so
  // it is live in BOTH profiles where a CMS is detected (and not-applicable on the
  // estate's own Next.js app). Read the per-scope aggregate.
  const cmsSt = await cmsScanForScope(orgId, scope);
  // supply-chain is OUTSIDE-IN: it reads the public page markup of the scope's domains, so
  // it is live in BOTH profiles where a domain serves pages, not-applicable where there is
  // nothing to read, unavailable on a fetch failure.
  const supplySt = await supplyChainForScope(orgId, scope);
  const nucleiSt = await nucleiScanForScope(orgId, scope);
  // cloud-posture (CSPM) is scope-aware: the estate reads its own cloud, a client reads its own authorized
  // cloud. Both read only their own scope's latest event (client-boundary), honest-unavailable / available
  // until a read-only role is wired.
  const cloudSt = await cloudPostureForScope(orgId, scope);
  const edgeSt = await edgeDeviceScanForScope(orgId, scope);
  const discoverySt = await discoveredAssetsForScope(orgId, scope);
  const breachSt = await breachExposureForScope(orgId, scope);
  const protoSt = await deprecatedProtocolsForScope(orgId, scope);
  const apiSt = await apiSecurityForScope(orgId, scope);
  const impersonationSt = await brandImpersonationForScope(orgId, scope);
  const exploitedSt = await exploitedNowCoverage(orgId, scope);
  const triageSt = await exploitabilityTriageCoverage(orgId, scope);
  const breachValSt = await breachDataValidationCoverage(orgId, scope);
  const incidentSt = await incidentReportingCoverage(orgId, scope);
  const identityAttackSt = await identityAttackCoverage(orgId, scope);
  const adAttackSt = await adAttackCoverage(orgId, scope);
  const ransomwareSt = await ransomwareReadinessCoverage(orgId, scope);
  // Host-agent control plane (Phase 0): for a CLIENT, a host-internal capability flips
  // live ONLY when an enrolled, active agent for that client has posted fresh signed
  // evidence inside the freshness window; it reads unavailable (never clean) when an
  // enrolled agent has gone silent past the window, and stays roadmap when no agent is
  // enrolled. The estate reads its own box locally, so the agent map is client-only.
  const agentCaps = scope.kind === "client" ? await hostAgentCapabilityStatesForClient(orgId, scope.clientId) : new Map<string, HostAgentCapState>();
  // The set of capability ids that did not complete in the LATEST sweep for this scope (fail-soft this
  // sweep). A capability in this set reads honest-INCOMPLETE below, so a partial sweep is never shown as a
  // clean complete assessment. The set is empty when the latest sweep completed cleanly.
  const latestRun = await prisma.sweepRun.findFirst({
    where: scope.kind === "client" ? { orgId, scope: "client", clientId: scope.clientId } : { orgId, scope: "estate" },
    orderBy: { createdAt: "desc" },
    select: { status: true, incompleteCapabilities: true },
  });
  const incompleteSet = new Set<string>(latestRun && latestRun.status !== "completed" ? latestRun.incompleteCapabilities : []);
  const cards: ExternalAgent[] = externalCatalog.map((a) => {
    if (a.id === "crypto-probe") {
      const via = "TLS transport (site-posture handshake)";
      if (!cryptoQr.enough) {
        return { ...a, state: "available", via, note: "Layer 1 outside-in readout; reads transport data once a domain is assessed" };
      }
      return {
        ...a,
        state: "live",
        via,
        note: `live: ${cryptoQr.assessedDomains} of ${cryptoQr.totalDomains} domain${cryptoQr.totalDomains === 1 ? "" : "s"} assessed, classical TLS (quantum-exposed); a Layer 1 readout, an assessment not a certification`,
      };
    }
    if (a.id === "backup-verify") {
      // Estate-only LIVE, mirroring vuln-scan/secret-scan: a client never sees it.
      if (scope.kind === "client") return clientHostGated(a, agentCaps);
      const via = "Backblaze B2 (read-only) + restore into scratch DB";
      if (!backupSt) return { ...a, state: "available", via, note: "ready on the estate; verifies recovery on its next run" };
      if (backupSt.status === "unavailable") {
        // Honest-undetermined: a real backup exists but the restore-test could not run (unverified), vs. we
        // could not even look. Neither is a FAILED.
        const note = backupSt.couldNotRun
          ? "a backup exists but the restore-test could not run; recovery UNVERIFIED (not a failure); client-host agent: roadmap"
          : "could not reach B2 or no backup found; recovery not assured; client-host agent: roadmap";
        return { ...a, state: "unavailable", via, note };
      }
      if (backupSt.status === "failed") {
        return { ...a, state: "unavailable", via, note: "restore-test FAILED (a real restore did not come back); backups may not recover; client-host agent: roadmap" };
      }
      const age = backupSt.ageHours != null ? `, ${Math.round(backupSt.ageHours)}h old` : "";
      return { ...a, state: "live", via, note: `live: off-box backup verified${age}, integrity ok; client-host agent: roadmap` };
    }
    if (a.id === "crowdsec") {
      // Estate-only LIVE, mirroring vuln-scan/secret-scan: a client never sees it
      // live and never sees its intrusion data.
      if (scope.kind === "client") return clientHostGated(a, agentCaps);
      const via = "CrowdSec LAPI / cscli (read-only)";
      if (!crowdsecSt) return { ...a, state: "available", via, note: "ready on the estate; reads CrowdSec on the next sweep" };
      if (crowdsecSt.status === "unavailable") {
        return { ...a, state: "unavailable", via, note: "could not reach CrowdSec (LAPI/cscli); no clean bill implied; client-host agent: roadmap" };
      }
      // The agent-card note states the SAME one breakdown (total active decisions and
      // the community-versus-local split) that the operational headline, the coverage
      // line, the panel, the PDF and the PPTX all state, derived from the one read.
      const bd = crowdsecSt.breakdown;
      const note = crowdsecSt.status === "found"
        ? bd
          ? `${bd.total} active decision${bd.total === 1 ? "" : "s"} (${bd.community} community blocklist pre-block${bd.community === 1 ? "" : "s"}, ${bd.localDetections} local detection${bd.localDetections === 1 ? "" : "s"})`
          : `${crowdsecSt.decisionCount} active decision${crowdsecSt.decisionCount === 1 ? "" : "s"}`
        : "reachable, no active decisions";
      return { ...a, state: "live", via, note: `live: ${note}; client-host agent: roadmap` };
    }
    if (a.id === "vuln-scan") {
      if (scope.kind === "client") return clientHostGated(a, agentCaps);
      const via = "Trivy (container image) and npm audit (dependency tree)";
      if (!vulnState) return { ...a, state: "available", via, note: "ready on the estate; runs on the next sweep" };
      if (vulnState.status === "unavailable") {
        return { ...a, state: "unavailable", via, note: "scan could not run (scanner or vuln DB unavailable); no clean bill implied; client-host agent: roadmap" };
      }
      const findingNote = vulnState.status === "found" ? `${vulnState.findingCount} finding${vulnState.findingCount === 1 ? "" : "s"} on the estate's own software` : "no vulnerabilities found on the last scan";
      return { ...a, state: "live", via, note: `live: ${findingNote}; client-host agent: roadmap` };
    }
    if (a.id === "secret-scan") {
      if (scope.kind === "client") return clientHostGated(a, agentCaps);
      const via = "gitleaks (source and config tree, redacted)";
      if (!secretState) return { ...a, state: "available", via, note: "ready on the estate; runs on the next sweep" };
      if (secretState.status === "unavailable") {
        return { ...a, state: "unavailable", via, note: `scan could not run: ${secretState.error ?? "scanner unavailable"}; no clean bill implied; client-host agent: roadmap` };
      }
      const findingNote = secretState.status === "found" ? `${secretState.findingCount} finding${secretState.findingCount === 1 ? "" : "s"} on the estate's own software` : "no exposed secrets found on the last scan";
      return { ...a, state: "live", via, note: `live: ${findingNote}; client-host agent: roadmap` };
    }
    if (a.id === "sbom") {
      // Estate-only LIVE, mirroring vuln-scan/secret-scan: a client never sees the
      // estate's component inventory. The CVEs stay owned by vuln-scan; the SBOM
      // inventories the components and annotates them with VEX.
      if (scope.kind === "client") return clientHostGated(a, agentCaps);
      const via = "Trivy (CycloneDX inventory + VEX)";
      // The same sbomState read and the same canonical classifier the cybersecurity-
      // page tile uses, so the card and the tile can never contradict.
      const surface = sbomSurfaceState(sbomSt);
      if (surface === "available") return { ...a, state: "available", via, note: "ready on the estate; inventories the components on the next sweep" };
      if (surface === "unavailable") {
        const why = sbomSt?.notScanned[0] ?? "scanner or vuln DB unavailable";
        return { ...a, state: "unavailable", via, note: `inventory could not run: ${why}; no inventory implied; client-host agent: roadmap` };
      }
      const withCves = sbomSt!.withCves > 0 ? `, ${sbomSt!.withCves} with known CVEs` : ", none with known CVEs";
      return { ...a, state: "live", via, note: `live: ${sbomSt!.componentCount} component${sbomSt!.componentCount === 1 ? "" : "s"} inventoried${withCves}; client-host agent: roadmap` };
    }
    if (a.id === "sast") {
      // Estate-only LIVE, mirroring vuln-scan/secret-scan/sbom: a client never sees
      // the estate's code findings.
      if (scope.kind === "client") return clientHostGated(a, agentCaps);
      const via = "Semgrep (vendored offline security ruleset)";
      if (!sastSt) return { ...a, state: "available", via, note: "ready on the estate; scans the source on the next sweep" };
      if (sastSt.status === "unavailable") {
        return { ...a, state: "unavailable", via, note: `scan could not run: ${sastSt.error ?? "scanner or ruleset unavailable"}; no clean bill implied; client-host agent: roadmap` };
      }
      const findingNote = sastSt.status === "found" ? `${sastSt.findingCount} code finding${sastSt.findingCount === 1 ? "" : "s"} on the estate's own software` : "no code findings on the last scan";
      // Documented, justified suppressions of known-intentional patterns are surfaced honestly (not
      // silently gone): they are removed from the findings BY DESIGN, never hidden.
      const suppNote = sastSt.suppressionCount > 0 ? `; ${sastSt.suppressionCount} documented suppression${sastSt.suppressionCount === 1 ? "" : "s"} of intentional cert-assessment patterns (justified)` : "";
      return { ...a, state: "live", via, note: `live: ${findingNote}${suppNote}; client-host agent: roadmap` };
    }
    if (a.id === "config-posture") {
      // Estate-only LIVE, mirroring the other Layer 2 capabilities: a client never
      // sees the estate's configuration findings.
      if (scope.kind === "client") return clientHostGated(a, agentCaps);
      const via = "Trivy misconfiguration (CIS Benchmarks)";
      if (!configSt) return { ...a, state: "available", via, note: "ready on the estate; checks the config on the next sweep" };
      if (configSt.status === "unavailable") {
        return { ...a, state: "unavailable", via, note: `scan could not run: ${configSt.error ?? "scanner or policy bundle unavailable"}; no clean bill implied; client-host agent: roadmap` };
      }
      const findingNote = configSt.status === "found" ? `${configSt.findingCount} config finding${configSt.findingCount === 1 ? "" : "s"} mapped to CIS` : "no config findings on the last scan";
      // Documented, justified suppressions of confirmed false positives are surfaced honestly (not silently
      // gone): they are removed from the findings BY DESIGN, never hidden. Mirrors the SAST card.
      const suppNote = configSt.suppressionCount > 0 ? `; ${configSt.suppressionCount} documented suppression${configSt.suppressionCount === 1 ? "" : "s"} of a confirmed false positive (justified)` : "";
      return { ...a, state: "live", via, note: `live: ${findingNote}${suppNote}; client-host agent: roadmap` };
    }
    if (a.id === "cloud-posture") {
      // CSPM is scope-aware and read-only. The estate reads its own cloud; a client reads its own
      // authorized cloud (client-boundary: cloudSt is already scope-bound). Honest states throughout:
      // available (no read-only role wired yet, never a fabricated clean), unavailable (a read could not
      // run), live found/clean on a real read-only assessment.
      const via = scope.kind === "client" ? "client-authorized read-only cloud role (AWS first)" : "estate read-only cloud role (AWS first; injectable provider)";
      if (cloudSt.state === "available") {
        const note = scope.kind === "client"
          ? `ready; authorize a client-granted read-only role to assess this client's cloud. ${CLOUD_AUTHORIZATION_NOTE}`
          : `ready; wire a read-only cloud role to assess the estate's own cloud. ${CLOUD_AUTHORIZATION_NOTE}`;
        return { ...a, state: "available", via, note };
      }
      if (cloudSt.state === "unavailable") {
        return { ...a, state: "unavailable", via, note: `cloud read could not run: ${cloudSt.error ?? "no read-only cloud provider configured"}; no clean bill implied. ${CLOUD_AUTHORIZATION_NOTE}` };
      }
      const exposedNote = cloudSt.exposedCount > 0 ? `, ${cloudSt.exposedCount} internet-exposed` : "";
      const findingNote = cloudSt.status === "found" ? `${cloudSt.findingCount} cloud finding${cloudSt.findingCount === 1 ? "" : "s"} mapped to CIS cloud foundations${exposedNote}` : "no cloud misconfigurations on the last assessment";
      return { ...a, state: "live", via, note: `live (read-only): ${findingNote}` };
    }
    if (a.id === "identity-access") {
      // Host-internal identity and access. The estate's own auth store is connected
      // today; a client's is gated on the client host agent, so a client reads roadmap
      // and lights up automatically when that host connects. PII-free note (counts and
      // states only, never an account).
      if (scope.kind === "client") return clientHostGated(a, agentCaps);
      const via = "the estate's own auth store (role and count level)";
      if (!identitySt) return { ...a, state: "available", via, note: "ready on the estate; assesses identity and access on the next sweep" };
      if (identitySt.status === "unavailable") {
        return { ...a, state: "unavailable", via, note: "auth store could not be read; no clean bill implied; client-host agent: roadmap" };
      }
      const mfa = identitySt.mfaEnforced ? "MFA enforced" : "MFA not enforced";
      const admin = identitySt.newAdmin === "detected" ? `${identitySt.newAdminCount} new admin` : identitySt.newAdmin === "baseline" ? "baseline recorded" : "no new admin";
      // Deepened identity-and-session posture, surfaced honestly (counts + which deep signals are not yet
      // wired, never a fabricated clean of an unwired dimension).
      const depthParts: string[] = [];
      if (identitySt.tokensRisky > 0) depthParts.push(`${identitySt.tokensRisky} token-hygiene`);
      if (identitySt.oauthRisky > 0) depthParts.push(`${identitySt.oauthRisky} risky OAuth grant${identitySt.oauthRisky === 1 ? "" : "s"}`);
      if (identitySt.serviceAccountSprawl > 0) depthParts.push(`${identitySt.serviceAccountSprawl} service-account sprawl`);
      if (identitySt.dormantOverPrivileged > 0) depthParts.push(`${identitySt.dormantOverPrivileged} stale/over-privileged`);
      const depthNote = depthParts.length ? `; depth: ${depthParts.join(", ")}` : "";
      const unwired = identitySt.unavailableSignals.length ? `; ${identitySt.unavailableSignals.length}/4 depth signals not yet wired (honest-unavailable)` : "";
      const note = identitySt.status === "found"
        ? `${identitySt.privilegedCount} privileged account${identitySt.privilegedCount === 1 ? "" : "s"}, ${mfa}, ${admin}${depthNote}${unwired}`
        : `${identitySt.privilegedCount} privileged account${identitySt.privilegedCount === 1 ? "" : "s"}, no identity findings${unwired}`;
      return { ...a, state: "live", via, note: `live: ${note}; client-host agent: roadmap` };
    }
    if (a.id === "crypto-inventory") {
      // Outside-in sections live on BOTH profiles; host-internal primitives are read
      // on the estate and roadmap for a client. So the capability is live where there
      // is signal, available before any domain is assessed, never roadmap overall.
      const via = "recorded TLS transport (outside-in) plus host-internal primitives on the estate";
      const sec3 = scope.kind === "estate" ? "host primitives read" : "host primitives roadmap";
      if (cryptoInv.status === "available") {
        return { ...a, state: "available", via, note: `ready; ${sec3}; inventories once a domain is assessed` };
      }
      const qn = cryptoInv.quantum.exposed
        ? `${cryptoInv.quantum.classicalDomains} of ${cryptoInv.quantum.totalDomains} domain${cryptoInv.quantum.totalDomains === 1 ? "" : "s"} classical (quantum-exposed)`
        : "no transport signal yet";
      return { ...a, state: "live", via, note: `live: ${cryptoInv.assessedDomains} domain${cryptoInv.assessedDomains === 1 ? "" : "s"} inventoried, ${qn}; ${sec3}` };
    }
    if (a.id === "os-patch") {
      // Estate-only LIVE (the deployed image's OS layer); a client is host-gated, so a
      // client reads roadmap until its host agent provides that host's image ref.
      if (scope.kind === "client") return clientHostGated(a, agentCaps);
      const via = "Trivy scan of the running container OS package layer (TRIVY_IMAGE_REF optional)";
      if (!osPatchSt) return { ...a, state: "available", via, note: "ready on the estate; scans the deployed image's OS patch posture on the next sweep" };
      if (osPatchSt.status === "unavailable") {
        return { ...a, state: "unavailable", via, note: `image OS layer could not be read: ${osPatchSt.error ?? "unavailable"}; no clean bill implied; client-host agent: roadmap` };
      }
      const note = osPatchSt.status === "found"
        ? `${osPatchSt.updateCount} OS package${osPatchSt.updateCount === 1 ? "" : "s"} with available updates${osPatchSt.patchLag ? " (patch lag)" : ""}`
        : "OS packages current, no available updates";
      return { ...a, state: "live", via, note: `live: ${note}; client-host agent: roadmap` };
    }
    if (a.id === "host-malware") {
      // Host-internal malware defence: the estate host's ClamAV scan evidence is read
      // today; a client's is gated on the installable client-host agent, so a client
      // reads roadmap and lights up automatically when that host provides its evidence.
      if (scope.kind === "client") return clientHostGated(a, agentCaps);
      const via = "ClamAV scan evidence on the host (read-only JSON)";
      if (!malwareSt) return { ...a, state: "available", via, note: "ready on the estate; reads the host malware scan evidence on the next sweep" };
      if (malwareSt.status === "unavailable") {
        return { ...a, state: "unavailable", via, note: `evidence could not be read: ${malwareSt.error ?? "unavailable"}; no clean bill implied; client-host agent: roadmap` };
      }
      const eng = malwareSt.engine ?? "ClamAV";
      const age = malwareSt.ageHours != null ? `${Math.round(malwareSt.ageHours)}h ago` : "unknown age";
      const note = malwareSt.status === "found"
        ? `${malwareSt.infectedCount} infected file${malwareSt.infectedCount === 1 ? "" : "s"} (${eng}, last scan ${age})`
        : malwareSt.status === "stale"
          ? `stale: last ${eng} scan ${age} (older than ${48}h, not asserted clean)`
          : `${malwareSt.filesScanned} files scanned, 0 infected (${eng}, last scan ${age})`;
      return { ...a, state: "live", via, note: `live: ${note}; client-host agent: roadmap` };
    }
    if (a.id === "infostealer-artifacts") {
      // Host-internal infostealer / credential-theft artifact detection: the estate host's deep-check
      // evidence is read today; a client's is gated on the installable client-host agent, so a client reads
      // roadmap and lights up automatically when that host provides its evidence. Honest-unavailable until
      // the deep-check hooks are wired (never a fabricated clean).
      if (scope.kind === "client") return clientHostGated(a, agentCaps);
      const via = "host agent deep-check evidence (read-only JSON); composes ClamAV / FIM / crowdsec / secret-scan";
      if (!infostealerSt) return { ...a, state: "available", via, note: "ready on the estate; reads the host deep-check evidence on the next sweep" };
      if (infostealerSt.status === "unavailable") {
        return { ...a, state: "unavailable", via, note: `deep-check not wired / evidence could not be read: ${infostealerSt.error ?? "unavailable"}; no clean bill implied; client-host agent: roadmap` };
      }
      const corr = infostealerSt.corroboration.length ? `, corroborated by ${infostealerSt.corroboration.join(", ")}` : "";
      const istNote =
        infostealerSt.status === "found"
          ? `${infostealerSt.confirmedCount} CONFIRMED infostealer artifact${infostealerSt.confirmedCount === 1 ? "" : "s"}${corr}${infostealerSt.breachStealerSignal === true ? "; correlated with a breach-exposure stealer-log exposure" : ""}`
          : infostealerSt.status === "detected-not-confirmed"
            ? `${infostealerSt.artifactCount} low-confidence indicator${infostealerSt.artifactCount === 1 ? "" : "s"} (detected, not confirmed; not escalated to a compromise)`
            : infostealerSt.status === "stale"
              ? `stale: last deep-check ${infostealerSt.ageHours != null ? `${Math.round(infostealerSt.ageHours)}h ago` : "unknown age"} (not asserted clean)`
              : "no infostealer artifact found (honest-empty pass)";
      return { ...a, state: "live", via, note: `live: ${istNote}; client-host agent: roadmap` };
    }
    if (a.id === "cms-scan") {
      // Outside-in CMS detection: live on BOTH profiles where a CMS is detected on an
      // in-scope domain; not-applicable when domains were scanned and no CMS was found
      // (the estate's own Next.js app, for example); unavailable when no domain could be
      // fetched; available before any scan. Never a fake finding or fake clean.
      const via = "outside-in WordPress fingerprint + WordPress.org (optional vuln DB)";
      if (cmsSt.state === "available") return { ...a, state: "available", via, note: "ready; scans the scope's domains outside-in on the next sweep" };
      if (cmsSt.state === "unavailable") return { ...a, state: "unavailable", via, note: "no in-scope domain could be fetched; no CMS posture asserted (no clean bill implied)" };
      if (cmsSt.state === "not-applicable") return { ...a, state: "not-applicable", via, note: `no CMS detected on ${cmsSt.sitesScanned} scanned domain${cmsSt.sitesScanned === 1 ? "" : "s"}; not applicable (outside-in, partial)` };
      // Honest known-vulnerable framing: a fresh read shows the count; a stale read (quota exhausted /
      // outage, last-known cached served) shows the count AS OF its timestamp and is never a fresh clean;
      // an unavailable read asserts no known-vuln picture (never "0 known-vulnerable"). Outdated-only when
      // no vuln DB is configured.
      const vulns = cmsSt.vulnDbAvailable
        ? cmsSt.vulnDbStatus === "stale"
          ? `, ${cmsSt.vulnCount} known-vulnerable as of ${cmsSt.vulnDbAsOf ? cmsSt.vulnDbAsOf.toISOString().slice(0, 10) : "an earlier scan"} (vuln DB quota exhausted, last-known)`
          : cmsSt.vulnDbStatus === "unavailable"
            ? `, vuln DB unavailable (no fresh known-vulnerability assessment; no clean bill implied)`
            : `, ${cmsSt.vulnCount} known-vulnerable`
        : "";
      return { ...a, state: "live", via, note: `live: CMS detected on ${cmsSt.detectedCount} domain${cmsSt.detectedCount === 1 ? "" : "s"}, ${cmsSt.outdatedCount} outdated component${cmsSt.outdatedCount === 1 ? "" : "s"}${vulns} (outside-in, partial${cmsSt.vulnDbAvailable ? "" : "; no vuln DB configured, outdated-only"})` };
    }
    if (a.id === "supply-chain") {
      // Outside-in web supply-chain monitor: live on BOTH profiles where a domain serves
      // pages; not-applicable where domains were read but loaded no third-party scripts;
      // unavailable when no page could be fetched; available before any scan.
      const via = "outside-in page fetch + third-party script inventory";
      if (supplySt.state === "available") return { ...a, state: "available", via, note: "ready; inventories the scope's domain scripts outside-in on the next sweep" };
      if (supplySt.state === "unavailable") return { ...a, state: "unavailable", via, note: "no in-scope domain page could be fetched; no supply-chain posture asserted (no clean bill implied)" };
      if (supplySt.state === "not-applicable") return { ...a, state: "not-applicable", via, note: `no third-party scripts loaded on ${supplySt.sitesScanned} scanned domain${supplySt.sitesScanned === 1 ? "" : "s"}; not applicable` };
      return { ...a, state: "live", via, note: `live: ${supplySt.thirdPartyCount} third-party script(s) inventoried, ${supplySt.knownBadCount} known-bad, ${supplySt.flaggedCount} flagged (missing SRI/known-bad)${supplySt.exemptCount > 0 ? `, ${supplySt.exemptCount} SRI-exempt (documented)` : ""}${supplySt.driftCount > 0 ? `, ${supplySt.driftCount} drifted` : ""}${supplySt.knownBadAvailable ? "" : "; no known-bad list configured"}` };
    }
    if (a.id === "nuclei-scan") {
      // Outside-in passive Nuclei scan: live on BOTH profiles where a domain serves;
      // not-applicable when nothing was reachable; unavailable on a scan failure.
      const via = "curated passive Nuclei template set (observe-only, vendored)";
      if (nucleiSt.state === "available") return { ...a, state: "available", via, note: "ready; runs the passive template set against the scope's domains on the next sweep" };
      if (nucleiSt.state === "unavailable") return { ...a, state: "unavailable", via, note: "no in-scope domain was reachable, so no passive scan ran (no clean bill implied)" };
      if (nucleiSt.state === "not-applicable") return { ...a, state: "not-applicable", via, note: `${nucleiSt.sitesScanned} domain(s) scanned, no passive template matched; not applicable` };
      return { ...a, state: "live", via, note: `live: ${nucleiSt.findingCount} passive finding(s) across ${nucleiSt.sitesScanned} domain(s)${nucleiSt.cveCount > 0 ? `, ${nucleiSt.cveCount} version-CVE (KEV + EPSS)` : ""}` };
    }
    if (a.id === "edge-device-scan") {
      // Outside-in edge-appliance fingerprint: live on BOTH profiles where a domain serves; not-applicable
      // when reachable but no appliance identified; unavailable when nothing was reachable. Partial by
      // nature. The known-exploited-firmware overlay is priority-only (it never moves the score).
      const via = "outside-in login-portal, header and TLS-cert fingerprint + CISA KEV correlation (observe-only)";
      if (edgeSt.state === "available") return { ...a, state: "available", via, note: "ready; fingerprints the scope's domains for edge/VPN/firewall appliances on the next sweep" };
      if (edgeSt.state === "unavailable") return { ...a, state: "unavailable", via, note: "no in-scope domain was reachable, so no fingerprint ran (no clean bill implied)" };
      if (edgeSt.state === "not-applicable") return { ...a, state: "not-applicable", via, note: `${edgeSt.sitesScanned} domain(s) scanned, no edge appliance identified (partial by nature); not applicable` };
      return { ...a, state: "live", via, note: `live: ${edgeSt.applianceCount} internet-facing appliance(s) identified across ${edgeSt.sitesScanned} domain(s)${edgeSt.knownExploitedCount > 0 ? `, ${edgeSt.knownExploitedCount} with known-exploited-firmware CVEs (CISA KEV)` : ""} (outside-in, partial)` };
    }
    if (a.id === "attack-surface-discovery") {
      // Outside-in attack-surface discovery: live on BOTH profiles once a run has stored a set;
      // unavailable only when the last run failed and there is no last-good set; available before any
      // run. Candidates are NEVER scanned or scored until ownership is verified (scope discipline).
      const via = "outside-in certificate-transparency + DNS discovery (observe-only, partial)";
      if (discoverySt.state === "available") return { ...a, state: "available", via, note: "ready; discovers the scope's external footprint from CT and DNS on the next sweep" };
      if (discoverySt.state === "unavailable") return { ...a, state: "unavailable", via, note: `the discovery provider was unavailable, so no footprint was read (no shadow-IT clean implied)${discoverySt.lastReason ? `: ${discoverySt.lastReason}` : ""}` };
      return { ...a, state: "live", via, note: `live: ${discoverySt.candidateCount} discovered candidate(s) awaiting ownership verification${discoverySt.newCount > 0 ? `, ${discoverySt.newCount} new (attack-surface drift)` : ""}, ${discoverySt.verifiedInScopeCount} verified-in-scope (outside-in, partial; candidates are not scanned or scored until verified)` };
    }
    if (a.id === "breach-exposure") {
      // Breach / infostealer exposure monitoring. The repo default is honest-UNAVAILABLE (no breach-intel
      // subprocessor configured), never a fabricated clean. It flips live when a provider is wired at the
      // deploy boundary. The exposure is reported, never the secret (only a fingerprint is kept).
      const via = "injectable breach-intel provider (subprocessor wired at deploy; secret never stored, only a fingerprint)";
      if (breachSt.state === "available") return { ...a, state: "available", via, note: "ready; queries the scope's verified assets once a breach-intel subprocessor is wired at the deploy boundary" };
      if (breachSt.state === "unavailable") return { ...a, state: "unavailable", via, note: "no breach-intel source configured, so no query ran (honest unavailable, never a 'no exposed credentials' clean). Going live requires contracting a breach-intel subprocessor, disclosing it in the DPA/subprocessor list, and wiring it at deploy" };
      return { ...a, state: "live", via, note: `live: ${breachSt.exposureCount} confirmed exposure(s)${breachSt.stealerCount > 0 ? `, ${breachSt.stealerCount} from stealer logs` : ""} (rotate now; the secret is never stored or shown, only a fingerprint plus metadata)` };
    }
    if (a.id === "deprecated-protocol-scan") {
      // Outside-in deprecated-protocol detection: live on BOTH profiles where a domain serves; not-
      // applicable when scanned but nothing deprecated; unavailable when nothing was scanned. Partial by
      // nature. The known-exploited overlay is priority-only (it never moves the score).
      const via = "outside-in TLS-handshake and service-banner protocol detection + CISA KEV correlation (observe-only)";
      if (protoSt.state === "available") return { ...a, state: "available", via, note: "ready; reads the deprecated/insecure protocols from the scope's TLS posture and exposed services on the next sweep" };
      if (protoSt.state === "unavailable") return { ...a, state: "unavailable", via, note: "no in-scope domain has a completed posture scan to read protocols from (no clean bill implied)" };
      if (protoSt.state === "not-applicable") return { ...a, state: "not-applicable", via, note: `${protoSt.sitesScanned} domain(s) read, no deprecated protocol exposed; not applicable (partial by nature)` };
      return { ...a, state: "live", via, note: `live: ${protoSt.findingCount} deprecated-protocol exposure(s) across ${protoSt.sitesScanned} domain(s)${protoSt.knownExploitedCount > 0 ? `, ${protoSt.knownExploitedCount} known-exploited (CISA KEV)` : ""} (outside-in, partial)` };
    }
    if (a.id === "api-security-scan") {
      // Outside-in API discovery + unauthenticated exposure checks: live on BOTH profiles where a domain
      // serves an API; not-applicable when scanned but no API surface found; unavailable when nothing was
      // reachable. The active auth/BOLA validation is a gated Layer 3 item, propose-only (never run here).
      const via = "outside-in API discovery + unauthenticated exposure checks (active auth/BOLA validation is gated Layer 3, propose-only)";
      if (apiSt.state === "available") return { ...a, state: "available", via, note: "ready; discovers the API surface and runs the unauthenticated exposure checks on the next sweep" };
      if (apiSt.state === "unavailable") return { ...a, state: "unavailable", via, note: "no in-scope domain was reachable, so no API discovery ran (no clean bill implied)" };
      if (apiSt.state === "not-applicable") return { ...a, state: "not-applicable", via, note: `${apiSt.sitesScanned} domain(s) probed, no API surface discovered; not applicable (partial by nature)` };
      return { ...a, state: "live", via, note: `live: ${apiSt.findingCount} API exposure/discovery finding(s) across ${apiSt.sitesScanned} domain(s)${apiSt.authCandidateCount > 0 ? `, ${apiSt.authCandidateCount} authenticated endpoint(s) proposed for gated Layer 3 auth/BOLA validation` : ""} (outside-in, partial; observe-only)` };
    }
    if (a.id === "brand-impersonation-scan") {
      // Brand-impersonation / typosquat detection: live on BOTH profiles once a scan has run; unavailable
      // only when the last run failed with no last-good set; available before any run. External-threat
      // dimension: it surfaces and alerts but never moves the own-surface posture score.
      const via = "free algorithmic generation + DNS/certificate-transparency confirmation + injectable WHOIS enrichment (observe-only)";
      if (impersonationSt.state === "available") return { ...a, state: "available", via, note: "ready; generates lookalikes for the scope's brand domains and confirms the real ones against DNS and certificate transparency on the next sweep" };
      if (impersonationSt.state === "unavailable") return { ...a, state: "unavailable", via, note: `the impersonation provider was unavailable, so no lookalikes were confirmed (no clean bill implied)${impersonationSt.lastReason ? `: ${impersonationSt.lastReason}` : ""}` };
      return { ...a, state: "live", via, note: `live: ${impersonationSt.domainCount} real lookalike domain(s)${impersonationSt.activeCount > 0 ? `, ${impersonationSt.activeCount} active (cert/content)` : ""}${impersonationSt.newCount > 0 ? `, ${impersonationSt.newCount} new` : ""} (external-threat dimension; does not move the posture score; outside-in, partial)` };
    }
    if (a.id === "exploited-now") {
      // Exploited-now reprioritization: composes KEV + active-news (live, stored) with the injectable EPSS
      // and live-exploitation telemetry (honest-unavailable until wired). Reprioritization ONLY; it never
      // moves the posture score or any severity. Present on BOTH profiles.
      const via = "composed KEV + EPSS + active-exploitation news + injectable live-exploitation telemetry (reprioritization only)";
      const providers = `EPSS: ${exploitedSt.epssWired ? "live" : "honest-unavailable until wired"}; live telemetry: ${exploitedSt.telemetryWired ? "live" : "honest-unavailable until wired"}`;
      if (exploitedSt.state === "available") return { ...a, state: "available", via, note: `ready; floats actively-exploited findings to the top by composing KEV, EPSS and active-exploitation news. ${providers}. No exploited-now match in scope yet (reprioritization only; moves no score)` };
      return { ...a, state: "live", via, note: `live: ${exploitedSt.count} finding(s) flagged exploited-now and floated to the top (reprioritization only; moves no score or severity). ${providers}` };
    }
    if (a.id === "exploitability-triage") {
      // Unified proven-exploitability-first triage: composes Layer 3 validation, the exposure graph,
      // KEV/exploited-now and SCA reachability. A priority overlay only; it moves no score and no
      // severity, and only Layer 3 marks "proven exploitable". Present on BOTH profiles.
      const via = "composed Layer 3 validation + exposure graph + KEV/exploited-now + SCA reachability (priority overlay only)";
      if (triageSt.state === "available") return { ...a, state: "available", via, note: "ready; ranks code, runtime and external findings by proven exploitability on the next sweep. No findings in scope yet (priority overlay only; moves no score)" };
      return { ...a, state: "live", via, note: `live: ${triageSt.total} finding(s) triaged by proven exploitability, ${triageSt.proven} proven (Layer 3 validated), ${triageSt.exploitable} on the exploitable head (proven + internet-reachable + actively-exploited). Priority overlay only; it moves no score or severity, and never claims exploitable without Layer 3 proof` };
    }
    if (a.id === "breach-data-validation") {
      // Breach-data validation: a leaked credential surfaced by breach-exposure, validated through the
      // gated credential-validation cage on an authorized login. Argus proposes; the gated engine executes
      // only on an active authorization. The plaintext is never persisted (only the fingerprint + result).
      const via = "breach-exposure (source) + the gated credential-validation validator (cage); propose-only here, executes only gated on owned staging";
      if (breachValSt.state === "available") return { ...a, state: "available", via, note: "ready; when breach-exposure surfaces a leaked credential for the client's own asset, Argus proposes a gated, lockout-aware validation (DENIED without an active authorization; the secret is never stored)" };
      return { ...a, state: "live", via, note: `live: ${breachValSt.candidates} leaked-credential finding(s) proposable for a gated validation, ${breachValSt.proven} already proven (still accepted on the authorized login). Propose-only; the gated engine executes only on an active authorization; the plaintext is never stored, only the fingerprint and result` };
    }
    if (a.id === "incident-reporting-readiness") {
      // CIRCIA / EO incident-reporting readiness lens: composes the Phase 6 validated ledger and the
      // per-client covered-entity flag. A readiness lens only, never a legal determination; it moves no
      // score. Honest-unknown until the flag is set. Present on BOTH profiles.
      const via = "composed Phase 6 validated-exposure assurance ledger + the per-client covered-entity flag (readiness lens, never a legal determination)";
      const appl = incidentSt.applicability === "covered-entity" ? "covered entity (CIRCIA applies)" : incidentSt.applicability === "not-covered" ? "not a covered entity (CIRCIA covered-entity reporting not applicable)" : "covered-entity applicability not set (honest-unknown)";
      if (incidentSt.state === "available") return { ...a, state: "available", via, note: `ready; computes the CIRCIA/EO reporting-readiness lens from real validated findings. Applicability: ${appl}. No validated finding in scope yet (readiness lens only, never a legal determination; moves no score)` };
      return { ...a, state: "live", via, note: `live: ${incidentSt.validated} Layer 3-validated finding(s) assessed for a CIRCIA/EO reporting-obligation readiness lens. Applicability: ${appl}. A readiness lens, NOT a legal determination or legal advice; route reporting decisions to counsel. Moves no score` };
    }
    if (a.id === "identity-attack-validation") {
      // Identity-first attack validation: an identity attack path is proposed for a gated, hop-by-hop
      // validation through the existing attack-path/credential cages. Argus proposes; the gated engine
      // executes only on an active authorization. Benign, lockout-aware, fingerprint-only, never destructive.
      const via = "exposure-graph identity paths + the existing attack-path and credential validators (composed; propose-only here, executes only gated)";
      if (identityAttackSt.state === "available") return { ...a, state: "available", via, note: "ready; when an identity attack path (MFA-not-enforced on a reachable privileged account) is present over confirmed findings, Argus proposes a gated, hop-by-hop, lockout-aware identity validation (DENIED without an active authorization; benign-proof-only)" };
      return { ...a, state: "live", via, note: `live: ${identityAttackSt.candidates} identity attack path(s) proposable for a gated validation, ${identityAttackSt.proven} proven traversable. Propose-only; the gated engine executes only on an active authorization; each hop is individually gated, lockout-aware, fingerprint-only and benign-proof-only, confirmed only when every hop validates` };
    }
    if (a.id === "ransomware-readiness") {
      // Safe ransomware-scenario simulation: the ransomware impact PATH (exfil reachable + EDR killable)
      // is PROVEN, never the act. Argus proposes technique references only; the gated, staging-only,
      // kill-switched Phase 5 engine executes per-step benign-proof-only and STOPS at the destructive
      // boundary. No encryption/exfil/destruction primitive exists in the repo; benign markers only,
      // every marker cleaned up. Present on BOTH profiles.
      const via = "Phase 5 adversary-emulation engine + ransomware actor mapping (composed; propose-only here, executes only gated and staging-only, benign-proof-only, stops at the destructive boundary)";
      if (ransomwareSt.state === "available") return { ...a, state: "available", via, note: "ready; when a confirmed exposure can anchor a ransomware-readiness proof, Argus proposes a benign, staging-only emulation of the exfil-reachability and EDR-killability proof steps (DENIED without an active authorization; the engine STOPS at the destructive boundary and NEVER encrypts, exfiltrates or destroys; benign markers only, every marker cleaned up)" };
      return { ...a, state: "live", via, note: `live: ${ransomwareSt.footholds} confirmed foothold(s) anchoring a ransomware-readiness proof, ${ransomwareSt.proven} already proven (benign path established). Propose-only; the gated engine executes only on an active authorization, staging-only, re-checks the kill-switch before every step, proves the impact PATH with benign markers only and STOPS at the destructive boundary (no encryption, exfiltration or destruction primitive exists in the repo); the remediation is the point` };
    }
    if (a.id === "ai-bom") {
      // AI exposure / AI-BOM: host-internal (the estate's own source/config), so a client
      // reads the honest client-host-agent roadmap. The estate reads its own AI surface.
      if (scope.kind === "client") return clientHostGated(a, agentCaps);
      const via = "secret-scan + config-posture AI extension (host-internal); CycloneDX ML-BOM";
      if (!aiBomSt) return { ...a, state: "available", via, note: "ready on the estate; detects the AI surface and builds the AI-BOM on the next sweep" };
      if (aiBomSt.status === "unavailable") return { ...a, state: "unavailable", via, note: "the AI surface could not be read; no clean bill implied; client-host agent: roadmap" };
      if (aiBomSt.status === "not-applicable") return { ...a, state: "not-applicable", via, note: "no AI surface detected on the estate; not applicable (EU AI Act high-risk obligations from 2 Aug 2026 apply only where AI is in use)" };
      const exposures = aiBomSt.keyCount + aiBomSt.endpointCount + aiBomSt.overPrivilegedCount;
      if (aiBomSt.status === "clean") return { ...a, state: "live", via, note: `live: AI surface inventoried (${aiBomSt.componentCount} component(s) in the ML-BOM), no exposure; client-host agent: roadmap` };
      return { ...a, state: "live", via, note: `live: ${exposures} AI exposure(s) (${aiBomSt.keyCount} key, ${aiBomSt.endpointCount} endpoint, ${aiBomSt.overPrivilegedCount} account), ${aiBomSt.componentCount} ML-BOM component(s); client-host agent: roadmap` };
    }
    if (a.id === "ad-attack-paths") {
      // AD attack-path exposure: a Layer 2 ASSESSMENT computed from the Windows/AD agent's signed AD
      // evidence (the privilege-escalation paths the configuration exposes toward Domain Admin), with the
      // gated Layer 3 validation proposed propose-only over confirmed footholds. The estate is Linux, so
      // it is honestly not-applicable there; on a client it is roadmap until the AD agent is enrolled.
      const via = "ad-posture signed evidence (assessment) + the existing attack-path cage (gated Layer 3 validation, propose-only)";
      if (adAttackSt.state === "not-applicable") return { ...a, state: "not-applicable", via: undefined, note: adAttackSt.note };
      if (adAttackSt.state === "roadmap") return { ...a, state: "coming-soon", via: undefined, note: adAttackSt.note };
      if (adAttackSt.state === "unavailable") return { ...a, state: "unavailable", via, note: adAttackSt.note };
      return { ...a, state: "live", via, note: `${adAttackSt.note}; ${adAttackSt.candidates} attack path(s) proposable for a gated validation (propose-only; DENIED without an active authorization)` };
    }
    if (a.id === "windows-host-posture" || a.id === "ad-posture") {
      // Windows / Active Directory host posture: a CLIENT capability read from the read-only Windows/AD host
      // agent's signed evidence, gated on the enrolled, scope-authorized agent, so a client reads roadmap
      // until enrolled and lights up automatically when the agent posts fresh signed evidence. The estate is
      // Linux, so on the estate it is honestly not-applicable (no Windows/AD host to read).
      if (scope.kind === "client") return clientHostGated(a, agentCaps);
      return { ...a, state: "not-applicable", via: undefined, note: "the estate runs on Linux, so there is no Windows or Active Directory host to read; this is a client capability (enrolled Windows/AD agent: roadmap)" };
    }
    return a;
  });
  // Honest-incomplete override: a capability that did not complete in the latest sweep reads INCOMPLETE
  // (separate from clean / unavailable / not-applicable), in BOTH profiles and the report, so an incomplete
  // sweep is never mistaken for a clean one.
  if (incompleteSet.size === 0) return cards;
  return cards.map((c) =>
    incompleteSet.has(c.id)
      ? { ...c, state: "incomplete" as ExternalAgentState, note: "did not complete in the latest sweep (timed out or errored, fail-soft); its last reading may be stale, not a clean assessment. Re-run the sweep to reassess." }
      : c
  );
}
