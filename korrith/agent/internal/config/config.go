// Package config resolves the agent's runtime configuration from a JSON config file and/or
// command-line flags (flags win). No secrets are required in the config except the one-time
// enrollment token, which is used once and then never needed again (the persisted scoped
// credential replaces it).
package config

import (
	"encoding/json"
	"errors"
	"flag"
	"os"
	"strings"
	"time"
)

type Config struct {
	BaseURL          string        `json:"baseUrl"`          // Korrith base URL, e.g. https://app.korrith.com
	EnrollmentToken  string        `json:"enrollmentToken"`  // one-time token; only needed for first enrollment
	StateDir         string        `json:"stateDir"`         // where the key + enrollment live (0600)
	HeartbeatSeconds int           `json:"heartbeatSeconds"` // interval between evidence cycles
	// The webroot the file-integrity collector checks (e.g. /var/www/html). Empty -> the collector reports
	// unavailable (it cannot check what it cannot locate; never a fabricated clean). Optional: an agent not
	// running file-integrity leaves it empty.
	Webroot string `json:"webroot"`
	// The host-malware (ClamAV) scan target. Empty -> defaults to Webroot; if BOTH are empty the collector
	// reports unavailable (it never scans "/" by default). A full AV scan is expensive, so it runs at most
	// once per cadence and returns the cached result in between.
	MalwareScanPath         string   `json:"malwareScanPath"`
	MalwareScanCadenceHours int      `json:"malwareScanCadenceHours"` // scan at most this often (default 12)
	// Web-writable directories the process-anomaly collector scans for webshell patterns (the dirs the
	// file-integrity core scan excludes, e.g. wp-content/uploads). Empty -> defaults to <webroot>/wp-content/
	// uploads when a webroot is set; the port/process snapshot runs regardless.
	WebWritableDirs []string      `json:"webWritableDirs"`
	RunOnce         bool          `json:"-"` // run a single cycle then exit (flag only)
	heartbeat       time.Duration `json:"-"`
}

func (c Config) Heartbeat() time.Duration { return c.heartbeat }

// Load parses flags (and an optional -config JSON file) into a validated Config. The
// heartbeat defaults to 5 minutes -- comfortably inside the server's 15-minute freshness
// window so a healthy agent never reads stale.
func Load(args []string) (Config, error) {
	fs := flag.NewFlagSet("korrith-agent", flag.ContinueOnError)
	var (
		configPath = fs.String("config", "", "path to a JSON config file (optional)")
		baseURL    = fs.String("base-url", "", "Korrith base URL")
		token      = fs.String("token", "", "one-time enrollment token (first run only)")
		stateDir   = fs.String("state-dir", "/var/lib/korrith-agent", "state directory for key + enrollment")
		heartbeat  = fs.Int("heartbeat-seconds", 300, "seconds between evidence cycles (must be < 900)")
		webroot    = fs.String("webroot", "", "webroot to check for file-integrity (e.g. /var/www/html); empty disables the check")
		malPath    = fs.String("malware-scan-path", "", "host-malware (ClamAV) scan target; empty defaults to -webroot")
		malCadence = fs.Int("malware-scan-cadence-hours", 12, "run the malware scan at most once per this many hours")
		webDirs    = fs.String("web-writable-dirs", "", "comma-separated web-writable dirs to scan for webshells; empty defaults to <webroot>/wp-content/uploads")
		runOnce    = fs.Bool("once", false, "run a single evidence cycle then exit")
	)
	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}

	c := Config{StateDir: "/var/lib/korrith-agent", HeartbeatSeconds: 300}
	if *configPath != "" {
		b, err := os.ReadFile(*configPath)
		if err != nil {
			return Config{}, err
		}
		if err := json.Unmarshal(b, &c); err != nil {
			return Config{}, err
		}
	}
	// Flags override file values when explicitly set.
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "base-url":
			c.BaseURL = *baseURL
		case "token":
			c.EnrollmentToken = *token
		case "state-dir":
			c.StateDir = *stateDir
		case "heartbeat-seconds":
			c.HeartbeatSeconds = *heartbeat
		case "webroot":
			c.Webroot = *webroot
		case "malware-scan-path":
			c.MalwareScanPath = *malPath
		case "malware-scan-cadence-hours":
			c.MalwareScanCadenceHours = *malCadence
		case "web-writable-dirs":
			c.WebWritableDirs = splitCSV(*webDirs)
		}
	})
	if c.MalwareScanCadenceHours <= 0 {
		c.MalwareScanCadenceHours = 12
	}
	c.RunOnce = *runOnce

	if c.BaseURL == "" {
		return Config{}, errors.New("base-url is required (flag -base-url or config baseUrl)")
	}
	if c.StateDir == "" {
		return Config{}, errors.New("state-dir is required")
	}
	if c.HeartbeatSeconds <= 0 || c.HeartbeatSeconds >= 900 {
		return Config{}, errors.New("heartbeat-seconds must be between 1 and 899 (inside the 15-minute freshness window)")
	}
	c.heartbeat = time.Duration(c.HeartbeatSeconds) * time.Second
	return c, nil
}

// splitCSV splits a comma-separated flag value into trimmed, non-empty entries.
func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	out := []string{}
	for _, p := range strings.Split(s, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
