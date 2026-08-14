import {
  LayoutDashboard,
  Users,
  Globe,
  Boxes,
  ShieldCheck,
  Atom,
  Workflow,
  Eye,
  CheckCircle2,
  History,
  Bot,
  Cpu,
  Crosshair,
  Syringe,
  ScanSearch,
  Handshake,
  BookOpen,
  Lightbulb,
  Newspaper,
  FileCheck2,
  BadgeCheck,
  Rocket,
  Compass,
  Settings as SettingsIcon,
  type LucideIcon,
} from "lucide-react";

/**
 * The central module registry from section 6. Every offering registers here and
 * exposes the same shape, so the shell can render navigation, access control and
 * cross module features without any module importing another. Modules stay
 * decoupled: they share the data layer, the Version Log and the event bus only.
 */

export type OrgRole = "owner" | "admin" | "member";

export type ModuleCapabilities = {
  // Can write entries to the platform wide Version Log.
  writesVersionLog: boolean;
  // Can emit events onto the shared platform event bus.
  emitsEvents: boolean;
  // Reacts to events emitted by other modules.
  receivesEvents: boolean;
  // Surfaces data to Argus for insight generation.
  surfacesToArgus: boolean;
};

export type ModuleDefinition = {
  id: string;
  label: string;
  description: string;
  icon: LucideIcon;
  route: string;
  // Roles allowed to see and open the module. Empty means all roles.
  access: OrgRole[];
  capabilities: ModuleCapabilities;
  // Built modules render real content; stubs follow the contract as placeholders.
  status: "built" | "stub";
  // Operator/estate-only: an operational surface that must never render in a client profile. Hidden
  // from the nav on a client profile and guarded by the page itself.
  estateOnly?: boolean;
};

const allRoles: OrgRole[] = ["owner", "admin", "member"];

export const modules: ModuleDefinition[] = [
  {
    id: "dashboard",
    label: "Dashboard",
    description: "Live overview of clients, websites, recent changes and Argus.",
    icon: LayoutDashboard,
    route: "/dashboard",
    access: allRoles,
    capabilities: {
      writesVersionLog: false,
      emitsEvents: false,
      receivesEvents: true,
      surfacesToArgus: false,
    },
    status: "built",
  },
  {
    id: "clients",
    label: "Clients",
    description: "Manage client records and their relationships.",
    icon: Users,
    route: "/clients",
    access: allRoles,
    capabilities: {
      writesVersionLog: true,
      emitsEvents: true,
      receivesEvents: true,
      surfacesToArgus: true,
    },
    status: "built",
  },
  {
    id: "websites",
    label: "Websites",
    description: "Sites tied to clients and their status.",
    icon: Globe,
    route: "/websites",
    access: allRoles,
    capabilities: {
      writesVersionLog: true,
      emitsEvents: true,
      receivesEvents: true,
      surfacesToArgus: true,
    },
    status: "built",
  },
  {
    id: "assets",
    label: "Assets",
    description: "Every asset, of any type, in one place: register a website, web app, system, host, database, data store, cloud account, network device, API, or other asset, with an honest-null identifier where it has no network address and ownership shown as verified or operator-asserted. Mark any asset crown-jewel with a data-sensitivity lifetime that feeds the harvest-now / decrypt-later timeline. A client sees its own assets in full; the estate sees a counts-only portfolio roll-up.",
    icon: Boxes,
    route: "/assets",
    access: allRoles,
    capabilities: {
      writesVersionLog: false,
      emitsEvents: false,
      receivesEvents: true,
      surfacesToArgus: false,
    },
    status: "built",
  },
  {
    id: "cybersecurity",
    label: "Cybersecurity",
    description: "Security assessment workspace.",
    icon: ShieldCheck,
    route: "/cybersecurity",
    access: allRoles,
    capabilities: {
      writesVersionLog: true,
      emitsEvents: true,
      receivesEvents: true,
      surfacesToArgus: true,
    },
    status: "built",
  },
  {
    id: "quantum",
    label: "Quantum Net",
    description: "The consolidated quantum surface: the crypto map (per-domain transport crypto), harvest-now-decrypt-later exposure (forward-dated as a window with stated assumptions), the cryptographic bill of materials (CBOM, with a CycloneDX export), and post-quantum migration progress (closed only on a real re-proof). A client sees its own detail; the estate sees the fleet migration board and the cross-client crypto-debt ranking, counts only. An assessment, never a certification; it moves no posture score.",
    icon: Atom,
    route: "/quantum",
    access: allRoles,
    capabilities: {
      writesVersionLog: true,
      emitsEvents: true,
      receivesEvents: true,
      surfacesToArgus: true,
    },
    status: "built",
  },
  {
    id: "automation",
    label: "Automation",
    description: "The operator automation surface: the DB-backed scheduler heartbeat, the real recurring jobs (sweeps, the News fetch, the nightly off-site backup) with their cadence and last run, the alert channels and triggers, and a unified activity log. Surfaces the real automation; adds no new engine.",
    icon: Workflow,
    route: "/automation",
    access: ["owner", "admin"],
    capabilities: {
      writesVersionLog: false,
      emitsEvents: false,
      receivesEvents: true,
      surfacesToArgus: false,
    },
    status: "built",
    estateOnly: true,
  },
  {
    id: "argus",
    label: "Argus",
    description: "The intelligence console: ranked risks, actions and opportunities.",
    icon: Eye,
    route: "/argus",
    access: ["owner", "admin"],
    capabilities: {
      writesVersionLog: true,
      emitsEvents: true,
      receivesEvents: true,
      surfacesToArgus: true,
    },
    status: "built",
  },
  {
    id: "recommendations",
    label: "Recommendations",
    description: "Argus turns what it sees on sweeps and host-agent evidence into a prioritized, forward-looking action list: remediate now, assess deeper, validate (gated, propose-only), and anticipate the next moves.",
    icon: Lightbulb,
    route: "/recommendations",
    access: allRoles,
    capabilities: {
      writesVersionLog: false,
      emitsEvents: false,
      receivesEvents: false,
      surfacesToArgus: true,
    },
    status: "built",
  },
  {
    id: "approvals",
    label: "Approvals",
    description: "The act half of the loop: approve or dismiss what Argus proposes.",
    icon: CheckCircle2,
    route: "/approvals",
    access: ["owner", "admin"],
    capabilities: {
      writesVersionLog: true,
      emitsEvents: true,
      receivesEvents: true,
      surfacesToArgus: true,
    },
    status: "built",
  },
  {
    id: "agents",
    label: "Agents",
    description: "The control center for internal and external agents on the spine.",
    icon: Bot,
    route: "/agents",
    access: ["owner", "admin"],
    capabilities: {
      writesVersionLog: false,
      emitsEvents: true,
      receivesEvents: false,
      surfacesToArgus: true,
    },
    status: "built",
  },
  {
    id: "host-agents",
    label: "Host Agents",
    description: "Host-agent control plane: enroll, monitor and revoke the agents that report host-internal capabilities.",
    icon: Cpu,
    route: "/host-agents",
    access: ["owner", "admin"],
    capabilities: {
      writesVersionLog: false,
      emitsEvents: true,
      receivesEvents: false,
      surfacesToArgus: false,
    },
    status: "built",
  },
  {
    id: "active-testing",
    label: "Active Testing",
    description: "Layer 3 Rules of Engagement and safety foundation: the active-testing authorizations, the arm and disarm controls, the armed engagements, and the global kill-switch. Off by default; the gate is the only path to action.",
    icon: Crosshair,
    route: "/active-testing",
    access: ["owner", "admin"],
    capabilities: {
      writesVersionLog: false,
      emitsEvents: true,
      receivesEvents: false,
      surfacesToArgus: false,
    },
    status: "built",
  },
  {
    id: "assurance",
    label: "Assurance",
    description: "Validated-exposure assurance: the audit-grade ledger of actively proven exposures, the closed find/validate/remediate/re-validate/prove loop, remediation prioritized by validated risk, the compliance-grade evidence mapping, and a tamper-evident evidence chain. Reads the Phase 2 to 5b validations; runs no active test.",
    icon: FileCheck2,
    route: "/assurance",
    access: allRoles,
    capabilities: {
      writesVersionLog: false,
      emitsEvents: false,
      receivesEvents: true,
      surfacesToArgus: true,
    },
    status: "built",
  },
  {
    id: "attestations",
    label: "Attestations",
    description: "Verifiable posture attestations: issue and view a signed, ledger-backed attestation with its honest post-quantum-pending note, verify any attestation with no Korrith account (1.2), see its lifecycle freshness/expiry/revocation (1.3), and the verifiable proof-of-non-exposure tested-absent claims (1.4). An assessment, never a certification or guarantee; on both profiles, a client sees only its own and the estate a counts-only portfolio.",
    icon: BadgeCheck,
    route: "/attestations",
    access: allRoles,
    capabilities: {
      writesVersionLog: false,
      emitsEvents: false,
      receivesEvents: true,
      surfacesToArgus: false,
    },
    status: "built",
  },
  {
    id: "news",
    label: "News",
    description: "Top trends in the hacking and quantum-security world, curated by Argus via scheduled web searches. US-focused by default with a regional dropdown and category filters.",
    icon: Newspaper,
    route: "/news",
    access: allRoles,
    capabilities: {
      writesVersionLog: false,
      emitsEvents: false,
      receivesEvents: false,
      surfacesToArgus: true,
    },
    status: "built",
  },
  {
    id: "adversary-view",
    label: "Adversary View",
    description: "The impersonation kill chain: lookalike domains targeting a brand, tracked over time as a grounded, observation-only lifecycle (registered -> weaponized -> live credential kit). Each stage reads confirmed, clear, or unknown from real probe evidence -- never a fabricated stage, and an unverified stage reads unknown, never clear. A client sees its own brand's confirmed lookalikes with their per-stage chain; the estate sees a per-client counts-only roll-up. External-threat intelligence; it moves no posture score.",
    icon: Crosshair,
    route: "/adversary-view",
    access: allRoles,
    capabilities: {
      writesVersionLog: false,
      emitsEvents: false,
      receivesEvents: false,
      surfacesToArgus: true,
    },
    status: "built",
  },
  {
    id: "fleet",
    label: "Fleet",
    description: "Fleet immunity: privacy-preserving cross-client herd immunity across the book. When a pattern is confirmed across the fleet it circulates as an ABSTRACT class only (an impersonation technique, a breach source type), never a client's identity, domain, secret, or finding detail; and only once >= K distinct clients carry it, so no single client is its identifiable source. The estate sees the circulating-pattern picture and per-client counts; a client sees 'your fleet-derived protections' -- the abstract patterns it has been checked against, with honest inoculation states, never another client's data. An assessment; it moves no posture score.",
    icon: Syringe,
    route: "/fleet",
    access: allRoles,
    capabilities: {
      writesVersionLog: false,
      emitsEvents: false,
      receivesEvents: false,
      surfacesToArgus: true,
    },
    status: "built",
  },
  {
    id: "detections",
    label: "Detections",
    description: "Detection-engineering loop: every validated attack pattern becomes an AUTHORED detection -- a concrete, portable rule/signature/query that would catch it next time, composing the fleet class patterns and the purple-team ATT&CK catalog. INERT: each detection is a PROPOSAL that deploys to nothing (deployed:false, shown on each) and runs nothing. Grounded, honest coverage -- authored (proposal) / gap-open (a real emulation found the technique undetected) / proven-to-catch (a real gated re-validation observed it detected) -- never a fabricated 'you're now protected'. A fleet detection is authored from the ABSTRACT class only, so it is ownerless and names no source client. Estate sees fleet + purple-team coverage; a client sees its own fleet-derived detections. An assessment; it moves no posture score.",
    icon: ScanSearch,
    route: "/detections",
    access: allRoles,
    capabilities: {
      writesVersionLog: false,
      emitsEvents: false,
      receivesEvents: false,
      surfacesToArgus: true,
    },
    status: "built",
  },
  {
    id: "trust-center",
    label: "Trust Center",
    description: "The channel / relying-party surface. Package the scope's validated posture into a self-contained, independently-verifiable bundle a relying party (a cyber-insurance underwriter, or a procurement / third-party-risk team) can check on its own cryptographic merits, with no Korrith account: the signed attestation, the 4.4 proof-replay artifacts, and the versioned reliance language, all re-verifiable offline (Ed25519 + hash chain) under a pinned signing key. Two lenses (underwriter / third-party-risk) over the same evidence. Honest states throughout (proven vs detected vs unavailable); an assessment of validated evidence as of the assessed date, with the versioned reliance language governing what may be relied upon; the posture score is the Layer-1 measure, surfaced as-is, with no new rating. A client sees its own attested posture; the estate a counts-only portfolio, no single client crossing.",
    icon: Handshake,
    route: "/trust-center",
    access: allRoles,
    capabilities: {
      writesVersionLog: false,
      emitsEvents: false,
      receivesEvents: true,
      surfacesToArgus: false,
    },
    status: "built",
  },
  {
    id: "startup-guide",
    label: "Startup Guide",
    description: "An ordered, step-by-step getting-started guide that reflects the real platform flow and honest states: add scope, run the first sweep, review posture, enrich the free feeds, configure alert delivery, work the Argus recommendations, remediate and re-sweep, the gated Layer 3 validation, the audit-grade report, and the assurance loop.",
    icon: Rocket,
    route: "/startup-guide",
    access: allRoles,
    capabilities: {
      writesVersionLog: false,
      emitsEvents: false,
      receivesEvents: false,
      surfacesToArgus: false,
    },
    status: "built",
  },
  {
    id: "journey-review",
    label: "Journey (review)",
    description: "Preview the plan-aware client onboarding journey for review -- estate-only. Inspect exactly what a client on each tier first sees, including the honest 'what your systems are missing'. Read-only: it affects no client, records nothing, and never gates. Switch the tier in-page to inspect each plan.",
    icon: Compass,
    route: "/journey",
    access: ["owner", "admin"],
    capabilities: {
      writesVersionLog: false,
      emitsEvents: false,
      receivesEvents: false,
      surfacesToArgus: false,
    },
    status: "built",
    estateOnly: true,
  },
  {
    id: "instructions",
    label: "Instructions",
    description: "How Korrith works, catalog-driven: operator architecture and capability guide on the estate, plain-language guide for a client.",
    icon: BookOpen,
    route: "/instructions",
    access: allRoles,
    capabilities: {
      writesVersionLog: false,
      emitsEvents: false,
      receivesEvents: false,
      surfacesToArgus: false,
    },
    status: "built",
  },
  {
    id: "settings",
    label: "Settings",
    description: "Estate operator configuration and per-client settings, with masked secrets and audited changes.",
    icon: SettingsIcon,
    route: "/settings",
    access: allRoles,
    capabilities: {
      writesVersionLog: false,
      emitsEvents: false,
      receivesEvents: false,
      surfacesToArgus: false,
    },
    status: "built",
  },
  {
    id: "version-log",
    label: "Version Log",
    description: "Platform wide changelog and audit trail.",
    icon: History,
    route: "/version-log",
    access: allRoles,
    capabilities: {
      writesVersionLog: true,
      emitsEvents: false,
      receivesEvents: true,
      surfacesToArgus: true,
    },
    status: "built",
  },
];

export function modulesForRole(role: string): ModuleDefinition[] {
  return modules.filter(
    (m) => m.access.length === 0 || m.access.includes(role as OrgRole)
  );
}

// The modules visible for a role AND the active profile scope: an estate-only operational module is
// hidden in a client profile, so an operator switched into a client never sees the operator surface.
export function visibleModulesForScope(role: string, scopeKind: "estate" | "client"): ModuleDefinition[] {
  return modulesForRole(role).filter((m) => !(m.estateOnly && scopeKind === "client"));
}

/**
 * Sidebar navigation grouping. The flat module list is organized into labelled sections for the app
 * shell, the SAME on the estate and a client profile (grouping is part of the shell, not a per-scope
 * surface). Each group lists the module ids it contains, in display order; a group with no visible
 * module for the active role/scope is omitted, and any visible module not placed in a group is still
 * shown (never hidden, never a 404). A null label means the group renders with no visible header
 * (Dashboard stands alone at the top), while still carrying an accessible label for the nav landmark.
 */
export type NavGroup = { id: string; label: string | null; moduleIds: string[] };

export const navGroups: NavGroup[] = [
  { id: "overview", label: null, moduleIds: ["dashboard"] },
  { id: "portfolio", label: "Portfolio", moduleIds: ["clients", "websites", "assets"] },
  { id: "posture", label: "Posture & Assurance", moduleIds: ["cybersecurity", "quantum", "assurance", "attestations"] },
  { id: "argus", label: "Argus", moduleIds: ["argus", "recommendations", "news", "adversary-view"] },
  { id: "fleet", label: "Fleet", moduleIds: ["fleet", "detections"] },
  { id: "trust-center", label: "Trust Center", moduleIds: ["trust-center"] },
  { id: "operations", label: "Operations", moduleIds: ["agents", "host-agents", "active-testing", "approvals", "automation"] },
  { id: "system", label: "System", moduleIds: ["startup-guide", "journey-review", "instructions", "settings", "version-log"] },
];

export type NavGroupResolved = { id: string; label: string | null; items: ModuleDefinition[] };

// The grouped, ordered nav for a role and the active profile scope. Resolves each group's module ids to
// the visible modules (role + scope filtered), drops empty groups, and appends any visible module not
// placed in a group under a trailing "More" section so nothing is ever dropped from the nav.
export function groupedNavForScope(role: string, scopeKind: "estate" | "client"): NavGroupResolved[] {
  const visible = visibleModulesForScope(role, scopeKind);
  const byId = new Map(visible.map((m) => [m.id, m]));
  const used = new Set<string>();
  const out: NavGroupResolved[] = [];
  for (const g of navGroups) {
    const items = g.moduleIds.map((id) => byId.get(id)).filter((m): m is ModuleDefinition => Boolean(m));
    for (const m of items) used.add(m.id);
    if (items.length) out.push({ id: g.id, label: g.label, items });
  }
  const leftover = visible.filter((m) => !used.has(m.id));
  if (leftover.length) out.push({ id: "more", label: "More", items: leftover });
  return out;
}

export function getModule(id: string): ModuleDefinition | undefined {
  return modules.find((m) => m.id === id);
}

export function getModuleByRoute(route: string): ModuleDefinition | undefined {
  return modules.find((m) => m.route === route);
}
