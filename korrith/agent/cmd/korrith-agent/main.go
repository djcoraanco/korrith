// Command korrith-agent is the Korrith host agent (Stage 1 skeleton): it enrolls once with
// an on-host Ed25519 key, then posts signed, PII-minimized evidence on a heartbeat inside
// the server's freshness window. Stage 1 ships one capability (os-patch) as a stub to prove
// the end-to-end contract; real collection is Stage 2.
//
// Security posture: the private key never leaves the host and is never logged; the scoped
// credential is never logged; a capability that cannot read posts unavailable, never clean.
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/G360Pmk/Korrith/agent/internal/collect"
	"github.com/G360Pmk/Korrith/agent/internal/config"
	"github.com/G360Pmk/Korrith/agent/internal/keystore"
	"github.com/G360Pmk/Korrith/agent/internal/protocol"
	"github.com/G360Pmk/Korrith/agent/internal/runner"
	"github.com/G360Pmk/Korrith/agent/internal/state"
)

// The readers this build ships:
//   - os-patch (S0): reads the host package manager.
//   - file-integrity (S1): checks the WordPress core against upstream checksums fetched via the Korrith proxy
//     (the agent's SINGLE destination). If no webroot is configured it honestly reports unavailable.
//
// RunOnce only posts capabilities the agent is authorized for, so an agent without the file-integrity grant
// simply never runs it. The checksum fetch is bound to the live cycle ctx so shutdown cancels a slow fetch.
func readersFor(ctx context.Context, client *http.Client, cfg config.Config, enr *state.Enrollment) []collect.Reader {
	fetch := func(version, locale string) (map[string]string, error) {
		return protocol.FetchWPChecksums(ctx, client, cfg.BaseURL, enr, version, locale)
	}
	// The malware scan target defaults to the webroot when no explicit path is set (never "/" by default).
	malwareTarget := cfg.MalwareScanPath
	if malwareTarget == "" {
		malwareTarget = cfg.Webroot
	}
	// The process-anomaly webshell scan defaults to the webroot's upload dir; the port/process snapshot runs
	// regardless of whether a web dir is configured.
	webDirs := cfg.WebWritableDirs
	if len(webDirs) == 0 && cfg.Webroot != "" {
		webDirs = []string{filepath.Join(cfg.Webroot, "wp-content", "uploads")}
	}
	return []collect.Reader{
		collect.OSPatch{},
		collect.NewFileIntegrity(cfg.Webroot, fetch),
		collect.NewHostMalware(malwareTarget, cfg.StateDir, time.Duration(cfg.MalwareScanCadenceHours)*time.Hour),
		collect.NewProcessAnomaly(webDirs),
	}
}

func main() {
	logger := log.New(os.Stderr, "korrith-agent ", log.LstdFlags|log.LUTC)

	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		logger.Fatalf("config: %v", err)
	}

	// On-host Ed25519 identity: generated once, persisted 0600, never logged.
	keys, created, err := keystore.LoadOrCreate(cfg.StateDir)
	if err != nil {
		logger.Fatalf("keystore: %v", err)
	}
	if created {
		logger.Printf("generated a new on-host agent key in %s (0600)", cfg.StateDir)
	}
	pub, err := keys.PublicKeySPKIPEM()
	if err != nil {
		logger.Fatalf("public key: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	client := &http.Client{Timeout: 30 * time.Second}

	enr, didEnroll, err := runner.EnsureEnrolled(ctx, client, cfg.BaseURL, cfg.EnrollmentToken, cfg.StateDir, pub)
	if err != nil {
		logger.Fatalf("enrollment: %v", err)
	}
	if didEnroll {
		logger.Printf("enrolled as agent %s for host %s (capabilities: %v)", enr.AgentID, enr.Host, enr.Capabilities)
	} else {
		logger.Printf("already enrolled as agent %s for host %s", enr.AgentID, enr.Host)
	}

	post := func() {
		if err := runner.RunOnce(ctx, client, cfg.BaseURL, enr, keys.Private(), readersFor(ctx, client, cfg, enr)); err != nil {
			// A post failure is logged, never fatal: the next heartbeat retries. A missed
			// heartbeat correctly reads unavailable on the server, never a fabricated clean.
			logger.Printf("evidence cycle: %v", err)
		} else {
			logger.Printf("evidence cycle posted")
		}
	}

	post() // one immediate cycle so coverage flips live promptly
	if cfg.RunOnce {
		return
	}

	ticker := time.NewTicker(cfg.Heartbeat())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			logger.Printf("shutting down")
			return
		case <-ticker.C:
			post()
		}
	}
}
