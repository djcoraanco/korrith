module github.com/G360Pmk/Korrith/agent

// Pinned Go version. The agent is a single static binary with CGO disabled; keep the
// toolchain pinned so release builds are reproducible.
go 1.22

// ZERO third-party dependencies by design. Everything the agent needs -- Ed25519 signing,
// SPKI/PKCS8 encoding, JSON transport, HTTP -- is in the Go standard library. There is no
// go.sum because there is nothing to lock. Any future dependency MUST be justified in a
// comment at its import site and pass the supply-chain review the roadmap flags (Korrith
// shipping a binary to client hosts makes this module a client-facing supply chain).
