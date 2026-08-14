// Package runner orchestrates the agent lifecycle: ensure enrolled (once), then post a
// signed evidence cycle per heartbeat. It is separated from main so the enrollment
// idempotency and the post cycle are unit-testable against an httptest server.
package runner

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"strings"

	"github.com/G360Pmk/Korrith/agent/internal/collect"
	"github.com/G360Pmk/Korrith/agent/internal/protocol"
	"github.com/G360Pmk/Korrith/agent/internal/state"
)

// EnsureEnrolled returns the agent's enrollment, enrolling exactly once. If an enrollment
// is already persisted it is returned unchanged (a no-op: no network call, no re-enroll).
// Otherwise it requires the one-time token, enrolls, and persists the result. The bool
// reports whether this call performed enrollment.
func EnsureEnrolled(ctx context.Context, client *http.Client, baseURL, token, stateDir, publicKeySPKIPEM string) (*state.Enrollment, bool, error) {
	existing, err := state.Load(stateDir)
	if err != nil {
		return nil, false, err
	}
	if existing != nil {
		return existing, false, nil // already enrolled: idempotent, do not re-enroll
	}
	if strings.TrimSpace(token) == "" {
		return nil, false, fmt.Errorf("not enrolled and no enrollment token provided")
	}
	enr, err := protocol.Enroll(ctx, client, baseURL, token, publicKeySPKIPEM)
	if err != nil {
		return nil, false, err
	}
	if err := state.Save(stateDir, enr); err != nil {
		return nil, false, err
	}
	return enr, true, nil
}

// RunOnce collects and posts one signed evidence payload per reader. A single capability
// failing to post never blocks the others; the aggregated error (if any) is returned.
// Collect enforces the honest-state rule, so a failed read posts unavailable, never clean.
func RunOnce(ctx context.Context, client *http.Client, baseURL string, enr *state.Enrollment, priv ed25519.PrivateKey, readers []collect.Reader) error {
	var errs []string
	for _, r := range readers {
		// Only post capabilities the agent is actually authorized for (defense in depth;
		// the server also rejects out-of-scope capabilities).
		if !contains(enr.Capabilities, r.Capability()) {
			continue
		}
		payload := collect.Collect(r)
		if err := protocol.PostEvidence(ctx, client, baseURL, enr, priv, r.Capability(), payload); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", r.Capability(), err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("evidence post errors: %s", strings.Join(errs, "; "))
	}
	return nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
