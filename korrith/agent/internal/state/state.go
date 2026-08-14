// Package state persists the agent's enrollment result on the host. This file holds the
// per-agent scoped CREDENTIAL returned once by enrollAgent, so it is written 0600 and its
// contents are never logged. Its presence is what makes enrollment idempotent: an already
// enrolled agent loads this and does not re-enroll.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const enrollmentFileName = "enrollment.json"

// Enrollment mirrors the server's EnrollResult (the success shape). clientId is a pointer
// because the server returns null for an estate host.
type Enrollment struct {
	AgentID      string   `json:"agentId"`
	Credential   string   `json:"credential"` // SENSITIVE: never log this.
	ClientID     *string  `json:"clientId"`
	Host         string   `json:"host"`
	Capabilities []string `json:"capabilities"`
	EnrolledAt   string   `json:"enrolledAt"`
}

// Load returns the persisted enrollment, or (nil, nil) if the agent has not enrolled yet.
func Load(stateDir string) (*Enrollment, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, enrollmentFileName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("state: read enrollment: %w", err)
	}
	var e Enrollment
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, fmt.Errorf("state: parse enrollment: %w", err)
	}
	if e.AgentID == "" || e.Credential == "" {
		return nil, fmt.Errorf("state: enrollment file is incomplete")
	}
	return &e, nil
}

// Save writes the enrollment 0600 (it carries the credential). Chmod after write forces
// 0600 regardless of umask.
func Save(stateDir string, e *Enrollment) error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("state: create state dir: %w", err)
	}
	b, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return fmt.Errorf("state: marshal enrollment: %w", err)
	}
	path := filepath.Join(stateDir, enrollmentFileName)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return fmt.Errorf("state: write enrollment: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("state: chmod enrollment: %w", err)
	}
	return nil
}
