# Korrith Platform Blueprint

The master plan we wire against. This document is the source of truth for what Korrith is, how it is structured, and the order it gets built. Everything is an agent on one spine, reporting to one brain.

## Positioning

Korrith is the AI security and assurance layer that sits above any host. Hosting providers and clouds sell a box or a set of primitives and stop there. The security market is a pile of separate expert tools that each need a specialist to run. Korrith unifies that toolchain under one AI brain, Argus, that watches continuously, reasons about what it sees, recommends fixes, acts on approval, and gets sharper across every client added.

The moat is not any single tool. It is the consolidation, the AI operation that a non-expert can run, the closed loop from finding to approved action, and the cross-client network effect. Those four together cannot be copied by spending money.

Brand line: secure infrastructure, quantum future. Internal company use first; client-facing and multi-tenant features come after the spine proves out.

## Operating principles

- Everything is an agent on the spine. No capability is a silo. Each one runs on the job runtime, reads and writes the unified event layer, and reports to Argus.
- Watch, recommend, act, with a human approval gate. Argus never executes an estate-changing action without an explicit approval.
- One event layer. Every signal from every agent lands in the same normalized store. That store feeds Argus and powers cross-client intelligence.
- Honesty over decoration. No fabricated data. Empty and quiet states are shown truthfully until real signals exist.
- Org-scoped, tokenized, both themes, reduced-motion respected, no hardcoded hex, no em dashes.
- Auditable. Once Argus can act, every action is recorded immutably with who or what, when, and the before and after.

## The spine

The spine is built once, before any capability agent. Every capability plugs into it.

1. System of record. The entities Korrith manages: Client, Site, Asset (server or host), Domain, Contact. Org-scoped, with detail pages you can drill into. This is the source of truth every aggregate number reads from.
2. Unified event layer. A single normalized events store plus an ingestion path. Source, type, severity, linked entity, payload, timestamp. Everything writes here.
3. Insight lifecycle. Findings with state (open, acknowledged, resolved), severity, source agent, and a link to the entity they concern. An insights inbox plus the Argus stream both read from this.
4. Approvals and initiatives. Argus proposes an action tied to an insight; a human approves or dismisses; on approval it dispatches through n8n. An approvals inbox is the act half of the loop.
5. The Argus engine. A Redis-backed job runtime and scheduler so agents run on cadence; an agent base abstraction; a server-side Anthropic reasoning client (reads ANTHROPIC_API_KEY from env) that turns events into ranked insights and drafted recommendations; pgvector memory so Argus learns each client's normal; approval-gated playbook execution through n8n.
6. Notifications. High and critical insights reach a human off-screen by email or Slack, with severity and escalation.
7. Audit and activity log. An immutable record of every action on the estate, separate from the product Version Log.

## Capability catalog

Each capability is an agent (or small set of agents) on the spine. Phase shows build order.

| Capability | Agent(s) | Produces | Phase |
| --- | --- | --- | --- |
| Client and site records | spine | the system of record | 1 |
| Event layer, insight lifecycle, approvals | spine | the backbone and the loop | 1 |
| Argus engine + first agent | argus-core, cert-watch | live ranked insights from real signals | 1 |
| Uptime and response monitoring | uptime-watch | up or down and latency per site | 2 |
| Security posture per site | header-scan, ssl-grade | the earned posture score | 2 |
| Vulnerability scanning | vuln-scan (Trivy, Nuclei) | CVE and live-site findings | 2 |
| Attack surface mapping | surface-map | exposed ports, subdomains, panels, leaks | 2 |
| Runtime threat detection and response | sentinel, CrowdSec | behavioral detections and one-approval containment | 3 |
| Identity and access audit | access-audit | key, MFA, stale and over-privileged findings | 3 |
| Secrets hygiene and leak watch | secret-scan, Infisical | exposed or weak secrets, auto-rotation | 3 |
| Incident response co-pilot | argus-ir | timeline, blast radius, drafted comms, post-incident report | 3 |
| Integrity attestation and trust seal | attestor | known-good, untampered verification | 4 |
| Continuous compliance | compliance-map | SOC 2, ISO 27001, PCI, HIPAA, GDPR readiness and evidence | 4 |
| Quantum readiness | crypto-probe | crypto inventory, PQC migration roadmap, readiness cert | 4 |
| Supply-chain integrity | sbom-watch | SBOM, fleet-wide CVE correlation, provenance | 4 |
| Resilience intelligence | backup-verify, dr-drill | immutable backups, proven restores, DR score | 5 |
| Cross-client threat network | argus-net | fleet-wide pre-hardening and benchmarking | 5 |
| Reporting and assurance portal | reporter | per-client security summaries and a verifiable badge | 5 |

## Phase order

- Phase 0, done. Server hardened, dashboard live with real Hostinger data, baseline snapshot and weekly backups, two-layer firewall, push-to-deploy.
- Phase 1, the spine vertical slice. The system of record, the event layer, the insight and approval lifecycle, the Argus engine core, one end-to-end agent (cert-watch) proving the full loop, dashboard wired to real data, basic notifications and audit log.
- Phase 2, monitoring and posture. Uptime, SSL and headers, vulnerability scanning, attack surface mapping. The posture score becomes earned.
- Phase 3, defense and response. Runtime detection and containment, identity and access audit, secrets and leak watch, the incident response co-pilot, CrowdSec at the edge.
- Phase 4, assurance and quantum. Integrity attestation and trust seal, the compliance engine, quantum readiness, supply-chain integrity.
- Phase 5, resilience and moat. Immutable backups with proven restores and DR scoring, the cross-client threat network and benchmarking, reporting and the client assurance portal.
- Cross-cutting, layered in as they fit. pgvector memory, the Infisical vault, deepening the event layer, n8n playbooks.

## What proves the loop

Phase 1 is done when one agent runs on its own, finds something real, Argus ranks it into an insight with a drafted recommendation, it appears on the dashboard, a human approves the fix, and the action is recorded. Once that single vertical slice works end to end, every other capability is the same pattern repeated.
