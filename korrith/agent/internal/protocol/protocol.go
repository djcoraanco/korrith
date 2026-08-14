// Package protocol speaks the two server endpoints: POST /api/agents/enroll and POST
// /api/agents/evidence. Enrollment registers the on-host public key and returns the scoped
// credential; the poster signs each evidence payload over the SAME canonical bytes the
// server verifies (package canonical) and posts it with nonce + issuedAt for the server's
// replay and freshness guards.
package protocol

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/G360Pmk/Korrith/agent/internal/canonical"
	"github.com/G360Pmk/Korrith/agent/internal/state"
)

// isoMillisUTC formats a timestamp as the server expects (e.g. 2026-07-23T12:00:00.000Z),
// parseable by `new Date(issuedAt)`. The exact string is what gets signed, so it is stable.
func isoMillisUTC(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z07:00")
}

func randNonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "n_" + hex.EncodeToString(b), nil
}

// Enroll POSTs the one-time token + SPKI public key and returns the persisted enrollment on
// success. A non-200 (used/expired/unknown token, bad key) is a hard error -- the agent is
// never told it enrolled when it did not.
func Enroll(ctx context.Context, client *http.Client, baseURL, token, publicKeySPKIPEM string) (*state.Enrollment, error) {
	reqBody, err := json.Marshal(map[string]any{"token": token, "publicKey": publicKeySPKIPEM})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, joinURL(baseURL, "/api/agents/enroll"), bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("enroll request: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	var out struct {
		OK           bool     `json:"ok"`
		Reason       string   `json:"reason"`
		AgentID      string   `json:"agentId"`
		Credential   string   `json:"credential"`
		ClientID     *string  `json:"clientId"`
		Host         string   `json:"host"`
		Capabilities []string `json:"capabilities"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("enroll: unparseable response (status %d)", resp.StatusCode)
	}
	if !out.OK || resp.StatusCode != http.StatusOK {
		// Do NOT include the response body verbatim beyond the server's reason; never log the token.
		return nil, fmt.Errorf("enroll rejected: %s", strings.TrimSpace(out.Reason))
	}
	return &state.Enrollment{
		AgentID:      out.AgentID,
		Credential:   out.Credential,
		ClientID:     out.ClientID,
		Host:         out.Host,
		Capabilities: out.Capabilities,
		EnrolledAt:   isoMillisUTC(time.Now()),
	}, nil
}

// PostEvidence signs and posts one capability payload. It builds the evidence core exactly
// as the server reconstructs it, canonicalizes it (package canonical), signs with the
// on-host key, and posts with the scoped credential in the x-agent-credential header.
func PostEvidence(ctx context.Context, client *http.Client, baseURL string, enr *state.Enrollment, priv ed25519.PrivateKey, capability string, payload map[string]any) error {
	nonce, err := randNonce()
	if err != nil {
		return err
	}
	issuedAt := isoMillisUTC(time.Now())

	// clientId is null for an estate host; a string for a client host. Build it as the
	// server does so the canonical bytes match.
	var clientID any = nil
	if enr.ClientID != nil {
		clientID = *enr.ClientID
	}

	core := map[string]any{
		"capability": capability,
		"clientId":   clientID,
		"host":       enr.Host,
		"nonce":      nonce,
		"issuedAt":   issuedAt,
		"payload":    payload,
	}
	canon, err := canonical.Marshal(core)
	if err != nil {
		// A non-signable core should never reach here (collect.Collect validates the payload),
		// but fail loud rather than post something the server cannot verify.
		return fmt.Errorf("canonicalize evidence core: %w", err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(canon)))

	// The wire body is ordinary JSON (transport only). The server reconstructs the core
	// from these fields and re-canonicalizes it to verify the signature, so the transport
	// key order is irrelevant -- only the canonical bytes matter.
	body := map[string]any{
		"agentId":    enr.AgentID,
		"capability": capability,
		"clientId":   clientID,
		"host":       enr.Host,
		"nonce":      nonce,
		"issuedAt":   issuedAt,
		"payload":    payload,
		"signature":  sig,
	}
	reqBody, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, joinURL(baseURL, "/api/agents/evidence"), bytes.NewReader(reqBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-agent-credential", enr.Credential) // the scoped credential authenticates the agent
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("evidence request: %w", err)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var out struct {
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal(rb, &out)
		return fmt.Errorf("evidence rejected (status %d): %s", resp.StatusCode, strings.TrimSpace(out.Reason))
	}
	return nil
}

func joinURL(base, path string) string {
	return strings.TrimRight(base, "/") + path
}
