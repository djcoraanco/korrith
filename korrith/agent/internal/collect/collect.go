// Package collect defines the capability readers and the SINGLE honest-state choke point
// that turns a reader into an evidence payload.
//
// THE LOAD-BEARING RULE: a reader that cannot read emits status=unavailable, NEVER clean.
// Fabricating a clean bill is the worst failure mode in this system. That rule is enforced
// here, in one place, so no individual reader can accidentally break it: Collect wraps every
// reader and, on ANY error, produces an unavailable payload. A reader NEVER returns "clean"
// itself by failing -- it can only return clean by explicitly, successfully reading a clean
// state.
//
// Data minimization is enforced at COLLECTION time (this is the primary control; the
// server ingest PII guard is the backstop): readers emit counts, roles, package names,
// paths, rule IDs and metadata only -- never a username, email, account name, file content
// or secret value.
package collect

import "github.com/G360Pmk/Korrith/agent/internal/canonical"

const (
	StatusFound       = "found"
	StatusClean       = "clean"
	StatusUnavailable = "unavailable"
	StatusStale       = "stale"
)

// Reader reads one capability's host-internal state. Read returns the evidence payload for a
// successful read (which MUST carry an explicit "status" of found or clean), or an error if
// the state could not be read. A Reader must never return a clean payload for a failed read
// -- it returns an error and lets Collect map it to unavailable.
type Reader interface {
	Capability() string
	Read() (map[string]any, error)
}

// Collect runs a reader and returns a signed-ready payload, enforcing the honest-state rule:
//   - Read error            -> {status: unavailable, error: <reason>}   (NEVER clean)
//   - Read ok but no status -> {status: unavailable, error: ...}        (defensive)
//   - Read ok with status   -> the reader's payload, unchanged
//
// The returned map is always safe to sign and post.
func Collect(r Reader) map[string]any {
	p, err := r.Read()
	if err != nil {
		return map[string]any{"status": StatusUnavailable, "error": safeReason(err.Error())}
	}
	status, ok := p["status"].(string)
	if !ok || (status != StatusFound && status != StatusClean && status != StatusStale) {
		// A reader that returned no explicit found/clean/stale status is treated as
		// unavailable, never assumed clean.
		return map[string]any{"status": StatusUnavailable, "error": "reader returned no valid status"}
	}
	// The payload MUST be signable (canonicalizable). A payload the signer would reject -- a
	// float, a non-ASCII map key -- becomes honest-unavailable HERE, at the choke point, so a
	// bad payload never crashes the daemon and never slips through as a fabricated clean. The
	// unavailable payload below is trivially signable (ASCII keys, string values).
	if _, err := canonical.Marshal(p); err != nil {
		return map[string]any{"status": StatusUnavailable, "error": "payload is not signable: " + safeReason(err.Error())}
	}
	return p
}

// safeReason keeps an error message short and free of anything that could carry sensitive
// material. Readers are responsible for not putting secrets in errors; this is a length
// backstop only (paths and tool names are allowed and useful for diagnosis).
func safeReason(s string) string {
	const max = 300
	if len(s) > max {
		return s[:max]
	}
	if s == "" {
		return "the read was unavailable"
	}
	return s
}
