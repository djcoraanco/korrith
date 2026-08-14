import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";
import { agents, isBuiltinAgent } from "@/lib/agents/registry";
import { vulnScanState } from "@/lib/agents/vuln-scan";
import { secretScanState } from "@/lib/agents/secret-scan";
import { sbomState, sbomSurfaceState } from "@/lib/agents/sbom";
import { sastState } from "@/lib/agents/sast";
import { configPostureState } from "@/lib/agents/config-posture";
import { crowdsecState } from "@/lib/agents/crowdsec";
import { backupVerifyState } from "@/lib/agents/backup-verify";
import { identityAccessState } from "@/lib/agents/identity-access";
import { quantumReadinessForScope } from "@/lib/crypto-probe";
import { cryptoInventoryForScope } from "@/lib/agents/crypto-inventory";
import { osPatchState } from "@/lib/agents/os-patch";
import { hostMalwareState } from "@/lib/agents/host-malware";
import { cmsScanForScope } from "@/lib/agents/cms-scan";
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

export type ExternalAgentState = "enabled" | "available" | "coming-soon" | "live" | "unavailable" | "not-applicable";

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
  { id: "identity-access", name: "identity-access", watches: "privileged accounts, MFA posture, new-admin and file-integrity compromise indicators", state: "coming-soon" },
  { id: "crypto-inventory", name: "crypto-inventory", watches: "consolidated cryptographic inventory: transport, certificates and keys, primitives, quantum exposure", state: "coming-soon" },
  { id: "os-patch", name: "os-patch", watches: "OS package patch posture on the deployed container image (available security updates)", via: "Trivy (image)", state: "coming-soon" },
  { id: "host-malware", name: "host-malware", watches: "malware-defence posture of the host from a scheduled ClamAV scan (infected files, signature freshness, scan recency)", via: "ClamAV scan evidence (read-only)", state: "coming-soon" },
  { id: "cms-scan", name: "cms-scan", watches: "outdated and known-vulnerable CMS components (WordPress core, plugins and themes) detected outside-in on a domain", via: "outside-in fingerprint + WordPress.org (and an optional vuln DB)", state: "coming-soon" },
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
export async function externalAgentsForScope(
  orgId: string,
  scope: ActiveScope
): Promise<ExternalAgent[]> {
  const [vulnState, secretState, crowdsecSt, backupSt, sbomSt, sastSt, configSt, identitySt, osPatchSt, malwareSt] =
    scope.kind === "estate"
      ? await Promise.all([vulnScanState(orgId), secretScanState(orgId), crowdsecState(orgId), backupVerifyState(orgId), sbomState(orgId), sastState(orgId), configPostureState(orgId), identityAccessState(orgId), osPatchState(orgId), hostMalwareState(orgId)])
      : [null, null, null, null, null, null, null, null, null, null];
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
  return externalCatalog.map((a) => {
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
      if (scope.kind === "client") {
        return { ...a, state: "coming-soon", via: undefined, note: "installable client-host agent: roadmap" };
      }
      const via = "Backblaze B2 (read-only) + restore into scratch DB";
      if (!backupSt) return { ...a, state: "available", via, note: "ready on the estate; verifies recovery on its next run" };
      if (backupSt.status === "unavailable") {
        return { ...a, state: "unavailable", via, note: "could not reach B2 or no backup found; recovery not assured; client-host agent: roadmap" };
      }
      if (backupSt.status === "failed") {
        return { ...a, state: "unavailable", via, note: "restore-test FAILED; backups may not recover; client-host agent: roadmap" };
      }
      const age = backupSt.ageHours != null ? `, ${Math.round(backupSt.ageHours)}h old` : "";
      return { ...a, state: "live", via, note: `live: off-box backup verified${age}, integrity ok; client-host agent: roadmap` };
    }
    if (a.id === "crowdsec") {
      // Estate-only LIVE, mirroring vuln-scan/secret-scan: a client never sees it
      // live and never sees its intrusion data.
      if (scope.kind === "client") {
        return { ...a, state: "coming-soon", via: undefined, note: "installable client-host agent: roadmap" };
      }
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
      if (scope.kind === "client") {
        return { ...a, state: "coming-soon", via: undefined, note: "installable client-host agent: roadmap" };
      }
      const via = "Trivy (container image) and npm audit (dependency tree)";
      if (!vulnState) return { ...a, state: "available", via, note: "ready on the estate; runs on the next sweep" };
      if (vulnState.status === "unavailable") {
        return { ...a, state: "unavailable", via, note: "scan could not run (scanner or vuln DB unavailable); no clean bill implied; client-host agent: roadmap" };
      }
      const findingNote = vulnState.status === "found" ? `${vulnState.findingCount} finding${vulnState.findingCount === 1 ? "" : "s"} on the estate's own software` : "no vulnerabilities found on the last scan";
      return { ...a, state: "live", via, note: `live: ${findingNote}; client-host agent: roadmap` };
    }
    if (a.id === "secret-scan") {
      if (scope.kind === "client") {
        return { ...a, state: "coming-soon", via: undefined, note: "installable client-host agent: roadmap" };
      }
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
      if (scope.kind === "client") {
        return { ...a, state: "coming-soon", via: undefined, note: "installable client-host agent: roadmap" };
      }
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
      if (scope.kind === "client") {
        return { ...a, state: "coming-soon", via: undefined, note: "installable client-host agent: roadmap" };
      }
      const via = "Semgrep (vendored offline security ruleset)";
      if (!sastSt) return { ...a, state: "available", via, note: "ready on the estate; scans the source on the next sweep" };
      if (sastSt.status === "unavailable") {
        return { ...a, state: "unavailable", via, note: `scan could not run: ${sastSt.error ?? "scanner or ruleset unavailable"}; no clean bill implied; client-host agent: roadmap` };
      }
      const findingNote = sastSt.status === "found" ? `${sastSt.findingCount} code finding${sastSt.findingCount === 1 ? "" : "s"} on the estate's own software` : "no code findings on the last scan";
      return { ...a, state: "live", via, note: `live: ${findingNote}; client-host agent: roadmap` };
    }
    if (a.id === "config-posture") {
      // Estate-only LIVE, mirroring the other Layer 2 capabilities: a client never
      // sees the estate's configuration findings.
      if (scope.kind === "client") {
        return { ...a, state: "coming-soon", via: undefined, note: "installable client-host agent: roadmap" };
      }
      const via = "Trivy misconfiguration (CIS Benchmarks)";
      if (!configSt) return { ...a, state: "available", via, note: "ready on the estate; checks the config on the next sweep" };
      if (configSt.status === "unavailable") {
        return { ...a, state: "unavailable", via, note: `scan could not run: ${configSt.error ?? "scanner or policy bundle unavailable"}; no clean bill implied; client-host agent: roadmap` };
      }
      const findingNote = configSt.status === "found" ? `${configSt.findingCount} config finding${configSt.findingCount === 1 ? "" : "s"} mapped to CIS` : "no config findings on the last scan";
      return { ...a, state: "live", via, note: `live: ${findingNote}; client-host agent: roadmap` };
    }
    if (a.id === "identity-access") {
      // Host-internal identity and access. The estate's own auth store is connected
      // today; a client's is gated on the client host agent, so a client reads roadmap
      // and lights up automatically when that host connects. PII-free note (counts and
      // states only, never an account).
      if (scope.kind === "client") {
        return { ...a, state: "coming-soon", via: undefined, note: "host-internal; lights up when the client host agent connects: roadmap" };
      }
      const via = "the estate's own auth store (role and count level)";
      if (!identitySt) return { ...a, state: "available", via, note: "ready on the estate; assesses identity and access on the next sweep" };
      if (identitySt.status === "unavailable") {
        return { ...a, state: "unavailable", via, note: "auth store could not be read; no clean bill implied; client-host agent: roadmap" };
      }
      const mfa = identitySt.mfaEnforced ? "MFA enforced" : "MFA not enforced";
      const admin = identitySt.newAdmin === "detected" ? `${identitySt.newAdminCount} new admin` : identitySt.newAdmin === "baseline" ? "baseline recorded" : "no new admin";
      const note = identitySt.status === "found"
        ? `${identitySt.privilegedCount} privileged account${identitySt.privilegedCount === 1 ? "" : "s"}, ${mfa}, ${admin}`
        : `${identitySt.privilegedCount} privileged account${identitySt.privilegedCount === 1 ? "" : "s"}, no identity findings`;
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
      if (scope.kind === "client") {
        return { ...a, state: "coming-soon", via: undefined, note: "installable client-host agent: roadmap" };
      }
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
      if (scope.kind === "client") {
        return { ...a, state: "coming-soon", via: undefined, note: "installable client-host agent: roadmap" };
      }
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
    if (a.id === "cms-scan") {
      // Outside-in CMS detection: live on BOTH profiles where a CMS is detected on an
      // in-scope domain; not-applicable when domains were scanned and no CMS was found
      // (the estate's own Next.js app, for example); unavailable when no domain could be
      // fetched; available before any scan. Never a fake finding or fake clean.
      const via = "outside-in WordPress fingerprint + WordPress.org (optional vuln DB)";
      if (cmsSt.state === "available") return { ...a, state: "available", via, note: "ready; scans the scope's domains outside-in on the next sweep" };
      if (cmsSt.state === "unavailable") return { ...a, state: "unavailable", via, note: "no in-scope domain could be fetched; no CMS posture asserted (no clean bill implied)" };
      if (cmsSt.state === "not-applicable") return { ...a, state: "not-applicable", via, note: `no CMS detected on ${cmsSt.sitesScanned} scanned domain${cmsSt.sitesScanned === 1 ? "" : "s"}; not applicable (outside-in, partial)` };
      const vulns = cmsSt.vulnDbAvailable ? `, ${cmsSt.vulnCount} known-vulnerable` : "";
      return { ...a, state: "live", via, note: `live: CMS detected on ${cmsSt.detectedCount} domain${cmsSt.detectedCount === 1 ? "" : "s"}, ${cmsSt.outdatedCount} outdated component${cmsSt.outdatedCount === 1 ? "" : "s"}${vulns} (outside-in, partial${cmsSt.vulnDbAvailable ? "" : "; no vuln DB configured, outdated-only"})` };
    }
    return a;
  });
}
