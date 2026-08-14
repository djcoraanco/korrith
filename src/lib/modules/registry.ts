import {
  LayoutDashboard,
  Users,
  Globe,
  ShieldCheck,
  Atom,
  Workflow,
  Eye,
  CheckCircle2,
  History,
  Bot,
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
    label: "Quantum Readiness",
    description: "Quantum readiness assessment workspace.",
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
    description: "View and trigger n8n workflows.",
    icon: Workflow,
    route: "/automation",
    access: ["owner", "admin"],
    capabilities: {
      writesVersionLog: true,
      emitsEvents: true,
      receivesEvents: true,
      surfacesToArgus: true,
    },
    status: "stub",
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

export function getModule(id: string): ModuleDefinition | undefined {
  return modules.find((m) => m.id === id);
}

export function getModuleByRoute(route: string): ModuleDefinition | undefined {
  return modules.find((m) => m.route === route);
}
