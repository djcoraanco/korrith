# Korrith Platform Architecture

Version 1. This is the source of truth for the Korrith product dashboard. Claude Code should read this file in full before scaffolding anything.

## 1. What this is

app.korrith.com is the product surface for Korrith: one modern, interactive dashboard that runs the whole operation and can be sold outward to clients. It is not a tile launcher. It is where every Korrith offering lives, where clients and their assets are managed, and where Argus surfaces what to do next.

Pieces that already exist around it:

- korrith.com is the public marketing site.
- panel.korrith.com is Coolify, the infrastructure admin. Team only.
- n8n.korrith.com is the automation engine.
- The platform runs on a Hostinger VPS managed by Coolify, with a shared Postgres and Redis already deployed.

## 2. Principles (do not violate these)

- Modular. Every offering is a self-contained module: Clients, Websites, meSEO, Cybersecurity, Quantum Readiness, Automation, Argus. Adding an offering means adding a module, never rewiring the core.
- Multi-tenant from day one. Everything is scoped to an Org. Today one operator Org runs the platform. The same model lets clients get their own logins later with no rebuild.
- Wired together. All modules share one data layer and one event stream. A change in one place can appear everywhere it matters, especially the Version Log, Argus, and notifications.
- Real identity. Authentication and org membership are handled by a proper auth layer, never hand-rolled.
- Forward-looking. Argus is a first-class layer that reads the whole platform state and proposes next actions, not a bolted-on chatbot.

## 3. Stack

- Framework: Next.js (App Router) with TypeScript.
- UI: Tailwind CSS plus shadcn/ui. Dark, modern, fortress aesthetic to match the brand.
- Database: the existing shared Postgres on Coolify.
- ORM: Prisma.
- Auth: Auth.js (NextAuth), OIDC ready, with org membership.
- Background and automation: n8n plus server-side routines that call the Anthropic API for Argus.
- Packaging: a Dockerfile so Coolify builds and deploys it from the repo via the deploy key.
- Runtime port: 3000. Public domain: app.korrith.com.

## 4. Theming (light and dark, built in from the start)

The dashboard ships with both a light theme and a dark theme from day one. The user can switch, and it can follow the system setting. One set of design tokens is the single source of truth for color, so every surface stays consistent: the shell, charts, analytics, tables, and any embedded views from Coolify or n8n.

How:

- Define every color as a CSS variable (a design token) in one theme file, with a light set and a dark set. Follow the shadcn/ui token names (background, foreground, card, popover, primary, secondary, muted, accent, destructive, border, input, ring) and add a chart palette (chart-1 through chart-5).
- Use next-themes for switching, with light, dark, and system options. Put the toggle in the top bar.
- Charts and analytics read their colors from the chart tokens, never from hard-coded hex values, so they recolor correctly in both themes.
- Any embedded or proxied view (Coolify status, n8n) sits on the themed surfaces and uses the same tokens wherever we control the styling.
- Tailwind is configured to map to these tokens, so utility classes and shadcn components both stay on-theme automatically.

Result: when a new chart, table, or analytics panel is added later, it inherits the correct colors in both themes with no extra work.

## 5. App shape

Top level layout:

- Left sidebar: module navigation.
- Top bar: org switcher, global search, notifications, account menu, theme toggle.
- Main area: the active module.
- Everything inside an authenticated, org-scoped shell.

Modules for v1. The Dashboard Home and Version Log are built fully. The rest are stubs that already follow the module contract so they slot in cleanly later:

- Dashboard Home: the landing view. Live overview of clients, websites, recent Version Log entries, and Argus recommendations.
- Clients: manage client records.
- Websites: sites tied to clients.
- meSEO: SEO product workspace.
- Cybersecurity: assessment workspace.
- Quantum Readiness: assessment workspace.
- Automation: view and trigger n8n workflows.
- Argus: the intelligence console.

## 6. Module contract

Every module is registered in a central registry and exposes a consistent shape so the shell can render it and so cross-module features work:

- id, label, icon, route.
- access rules (which org roles can see it).
- the ability to write Version Log entries.
- the ability to emit and receive platform events.
- the ability to surface data to Argus.

This is what wiring means in practice. Modules do not call each other directly. They share the data layer, write to the Version Log, and emit events on a shared bus. Anything that needs to react, reacts.

## 7. Version Log (build this fully in v1)

A first-class, platform-wide changelog. Every meaningful update anywhere in Korrith records an entry. It is both an internal audit trail and a client-facing record of what changed.

Each entry has:

- timestamp
- author (a user, or Argus, or an automation)
- scope: platform, module, client, or website
- target: which specific client, website, or module it refers to
- type: major, minor, or patch
- title
- description
- optional links to related entities

Behaviour:

- Any module writes an entry through one shared function.
- n8n workflows and agents write entries by posting to an authenticated dashboard API route.
- The Dashboard Home shows the latest entries.
- A dedicated Version Log view shows the full timeline, filterable by scope, target, and type.
- Later, a client viewing their own org sees only their entries.

## 8. Argus layer

Argus is the forward-thinking layer. The v1 is already useful and grows over time.

v1:

- A server-side routine reads the current platform state: clients, websites, security posture, recent Version Log, open items.
- It calls the Anthropic API to produce a ranked list of insights: risks to address, next actions, and opportunities.
- Results are stored as Argus Insights and shown on the Dashboard Home and in the Argus console.
- Argus can write Version Log entries and trigger n8n workflows when permitted.

Growth path toward the five to ten steps ahead goal:

- Feed Argus more signals over time (scan results, traffic, client activity, automation outcomes).
- Let Argus draft multi-step plans and propose them for approval.
- Let approved plans run as agent and n8n sequences, with every step recorded in the Version Log.

Argus gets smarter as more of the platform is wired in. It does not promise magic on day one. It promises a clear, growing stream of what to do next and why.

## 9. Server side and automation

- n8n holds the automation workflows. The dashboard exposes a small, authenticated API so n8n and agents can write Version Log entries, write Argus Insights, and update module data.
- Long-running or scheduled Argus work runs server-side, not in the browser.
- Secrets (Anthropic API key, n8n credentials, database URL) are set as environment variables in Coolify, never committed to the repo.

## 10. Data model (starting point)

Prisma sketch. Claude Code may refine names but should keep this shape.

- Org: id, name, type (operator or client), createdAt.
- User: id, email, name, role (owner, admin, member), orgId.
- Client: id, name, orgId, status, contact fields.
- Website: id, name, url, clientId, status.
- ModuleState: id, moduleId, orgId, settings (json).
- VersionLogEntry: id, orgId, authorType (user, argus, automation), authorId, scope, targetType, targetId, changeType (major, minor, patch), title, description, createdAt.
- ArgusInsight: id, orgId, kind (risk, action, opportunity), title, body, priority, status (new, seen, done, dismissed), createdAt.
- AutomationRun: id, orgId, workflow, status, startedAt, finishedAt, summary.

## 11. Build order

- Phase 1 (this kickoff): scaffold the project, the light and dark theme system, the auth and org shell, the module registry, the Dashboard Home, the Version Log in full, and an Argus console with the v1 insight flow. Add the Dockerfile and the Prisma schema. Get it deploying on Coolify at app.korrith.com.
- Phase 2: fill in Clients and Websites as real modules that write to the Version Log.
- Phase 3: wire n8n and the dashboard API both ways, then turn on the first live Argus insight run.
- Phase 4: client-facing logins, giving a client org its own scoped view.

## 12. Constraints

- No em dashes anywhere in generated copy or UI text.
- Every color comes from a theme token. No hard-coded hex values in components or charts.
- Dark, modern, high-trust visual style, with a clean light theme as the counterpart.
- Tenant scoping on every database query from the start.
- Do not hand-roll auth.
- Keep modules decoupled. Shared data layer and event bus only.
