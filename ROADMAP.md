# Korrith roadmap

Forward plan for the Korrith operations console. These are phased epics with the
components named. Nothing here is built yet. Phase 1 (the console redesign) and
Phase 1.5 (the backup foundation) ship separately; this file is the plan for
what comes after.

## Argus brain

Make Argus a continuously running intelligence layer rather than an on-demand
sweep.

- Job runtime and scheduler: a Redis-backed job runtime and scheduler so
  sub-agents (cert-watch, header-scan, threat-triage, vuln-scan, crypto-probe,
  backup-verify) run continuously and report their findings into Argus.
- Memory: pgvector on the existing Postgres so Argus stores embeddings of each
  client's normal behavior and learns what is routine, surfacing true anomalies.
- Approval-gated playbooks: Argus drafts a fix, presents it for one approval, and
  on approval runs it through n8n, recording every step in the Version Log.

## Signals

Feed Argus more, higher-quality signals from across the estate.

- CrowdSec: a web application firewall and intrusion detection layer in front of
  client sites, feeding blocked-threat and attack-pattern signals to Argus.
- Scanning: Trivy for container image scanning and Nuclei for live-site scanning,
  both feeding the vuln-scan agent.
- Log aggregation: centralized log collection so every event from every service
  reaches Argus in one stream.
- Secrets: an Infisical secrets vault with automatic rotation, replacing static
  environment secrets over time.

## Quantum

Turn Quantum Readiness from a score into a working program.

- Crypto-inventory scanner: maps each client's algorithms and certificates and
  flags the quantum-vulnerable ones.
- Hybrid post-quantum TLS: X25519 plus Kyber at the edge for client sites.
- Migration roadmap engine: a per-client plan that sequences the move to
  post-quantum cryptography.

## Reliability

Make the platform recoverable and self-checking.

- Automated backups with tested restores: Phase 1.5 seeds this with daily off-box
  dumps and a restore-test; extend to multi-target retention and alerting.
- Warm standby: a disaster-recovery replica that can take over quickly.
- Synthetic uptime checks: active probes on every client site, not just the
  platform.
- Infrastructure as code: the whole platform described and provisioned from code.

## Moat

Compounding advantages no single client could build alone.

- Unified event layer: one event store that every module writes to and that feeds
  Argus, so a change anywhere is visible everywhere it matters.
- Cross-client benchmarking: anonymized comparison across the estate so Argus can
  surface patterns and risks that are invisible from inside any one client.
