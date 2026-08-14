# Korrith host agent

A single static Go binary that runs on a host, enrolls once with an on-host Ed25519 key, and
posts signed, PII-minimized evidence to Korrith on a heartbeat. Read-only and outbound-only.

**Stage 1 (this): the skeleton.** Enrollment handshake, signed evidence poster, heartbeat, and
ONE capability (`os-patch`) stubbed with a hardcoded payload to prove the end-to-end contract.
No real collection yet -- that is Stage 2. No self-update mechanism (out of scope for v1;
releases are signed artifacts).

The server-side control plane (enrollment, two-party authorization, Ed25519 verification,
freshness/replay/PII guards, evidence -> findings) already exists and is NOT part of this
directory -- see `src/lib/agents/host-agent.ts`.

## Design constraints

- **Zero third-party dependencies.** Standard library only (see `go.mod`). Any future dep must
  be justified at its import site and pass supply-chain review.
- **CGO disabled**, single static binary. Build: `CGO_ENABLED=0 go build -o bin/korrith-agent ./cmd/korrith-agent`
- **The private key never leaves the host and is never logged.** It is generated on the host,
  persisted `0600` in the state dir, and used only to sign. The scoped credential is likewise
  never logged.
- **A capability that cannot read posts `status: unavailable`, never `clean`.** This is enforced
  in one place (`internal/collect.Collect`) so no reader can fabricate a clean bill -- the worst
  failure mode in this system.
- **Data minimization at collection time.** Readers emit counts, roles, package names, paths,
  rule IDs and metadata only -- never a username, email, account name, file content, or secret.
  The server ingest PII guard is the backstop, not the primary control.

## Layout

```
cmd/korrith-agent/      main: config -> keys -> enroll-once -> heartbeat post loop
internal/canonical/     byte-for-byte port of the server's stableStringify (what gets signed)
internal/keystore/      on-host Ed25519 key: generate once (0600), load idempotently
internal/state/         persisted enrollment (agentId + scoped credential), 0600
internal/protocol/      POST /api/agents/enroll and /api/agents/evidence (sign here)
internal/collect/       Reader interface + the honest-state Collect choke point + os-patch stub
internal/runner/        ensure-enrolled (idempotent) + one post cycle
internal/config/        JSON config file + flags
packaging/systemd/      least-privilege systemd unit
testdata/               the cross-language signing contract fixture (shared with the gate test)
```

## Enroll and run

```
# One-time enrollment token comes from the Korrith console (after the client countersigns the
# host-agent authorization). The token is single-use and expires in 15 minutes.
sudo korrith-agent --base-url https://app.korrith.com --token <ONE_TIME_TOKEN> --once

# Then run under systemd with just the config file (no token needed again):
sudo cp packaging/systemd/korrith-agent.service /etc/systemd/system/
sudo mkdir -p /etc/korrith-agent && sudo cp packaging/config.example.json /etc/korrith-agent/config.json
sudo systemctl enable --now korrith-agent
```

## Tests

```
go test ./...
```

- `internal/canonical`  -- Go canonical bytes + Ed25519 signature match the shared fixture
  (locks the agent to the same contract the server gate test verifies).
- `internal/keystore`   -- key file is `0600`; re-run is a no-op (never regenerates the key).
- `internal/collect`    -- a reader error yields `unavailable`, never `clean`.
- `internal/runner`     -- enrollment happens once (idempotent); posted signatures verify
  against a server-shaped verifier.

The server side of the contract is locked in the main repo gate by
`test/host-agent-go-contract.test.mts`, which verifies the SAME fixture signature with the real
`verifyEvidenceSignature`. Ed25519 is deterministic (RFC 8032), so the two sides sign/verify
identical bytes.
