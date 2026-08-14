package collect

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
)

// OSPatch is the os-patch capability reader (Stage 0 -- the REAL collector, replacing the Stage 1 stub).
//
// It reads the host's package manager for packages with an available update and emits the exact payload
// shape the server's host-agent-findings.ts osPatchFindings converter consumes:
//
//	{ status, osFamily, updates: []string (package NAMES), updateCount, totalOsPackages }
//
// updates is a STRING ARRAY of package names, NOT objects: the server ingest PII guard
// (evidencePiiViolation) rejects any array of objects as "a list of per-account records", and the converter
// reads arr(p.updates).map(str). Package names only -- no account data of any kind is ever read here.
//
// THE HONESTY RULE (the core invariant): if no supported package manager is found, or the read fails, or the
// output cannot be parsed, Read returns an ERROR so Collect emits status="unavailable" -- NEVER a fabricated
// clean, and never the old stub's fake {openssl,libc6,curl}. A host whose patch posture cannot be read reports
// UNAVAILABLE, not clean.
//
// v1 supports three managers, tried in order: apt (debian/ubuntu), dnf/yum (rhel/fedora), apk (alpine). It
// reports ALL packages with an available update (not security-only): apt/apk do not cleanly separate a
// security channel without extra host config, so reporting every available update is the honest,
// non-under-counting choice; security-only classification is a later refinement.
type OSPatch struct {
	// Test seams; nil -> the real implementations. Kept unexported so a production `collect.OSPatch{}`
	// (main.go) uses the real host commands, while collect_test.go injects fakes to prove the honesty paths
	// without a live package manager.
	lookPath func(string) (string, error)
	run      func(name string, args ...string) (stdout string, exitCode int, err error)
}

func (OSPatch) Capability() string { return "os-patch" }

func (o OSPatch) look(name string) (string, error) {
	if o.lookPath != nil {
		return o.lookPath(name)
	}
	return exec.LookPath(name)
}

func (o OSPatch) exec(name string, args ...string) (string, int, error) {
	if o.run != nil {
		return o.run(name, args...)
	}
	return execRun(name, args...)
}

// execRun runs a command and returns its stdout, its process exit code, and an error ONLY when the process
// could not be started (e.g. binary not found). A non-zero exit is returned via exitCode (err nil) so a
// caller can interpret manager-specific codes (dnf check-update returns 100 when updates exist).
func execRun(name string, args ...string) (string, int, error) {
	cmd := exec.Command(name, args...)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = io.Discard
	err := cmd.Run()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return stdout.String(), ee.ExitCode(), nil
		}
		return "", -1, err
	}
	return stdout.String(), 0, nil
}

func (o OSPatch) Read() (map[string]any, error) {
	// Try each supported manager in order. The FIRST one present on PATH is used; if its read or parse
	// fails, that is an error (unavailable), not a fall-through to another manager (a host has one).
	if _, err := o.look("apt"); err == nil {
		return o.readApt()
	}
	if _, err := o.look("dnf"); err == nil {
		return o.readDnf("dnf")
	}
	if _, err := o.look("yum"); err == nil {
		return o.readDnf("yum")
	}
	if _, err := o.look("apk"); err == nil {
		return o.readApk()
	}
	return nil, errors.New("no supported package manager found on PATH (apt, dnf, yum, apk)")
}

func (o OSPatch) readApt() (map[string]any, error) {
	// `apt list --upgradable` reads the local package lists (no network) and is the stable machine-readable
	// listing of packages with an available upgrade.
	out, code, err := o.exec("apt", "list", "--upgradable")
	if err != nil {
		return nil, fmt.Errorf("apt read failed: %w", err)
	}
	if code != 0 {
		return nil, fmt.Errorf("apt list --upgradable exited %d", code)
	}
	names, perr := parseAptUpgradable(out)
	if perr != nil {
		return nil, perr
	}
	total, _ := o.countLines("dpkg-query", "-f", ".\n", "-W") // best-effort; omitted when it fails
	return patchPayload("debian", names, total), nil
}

func (o OSPatch) readDnf(bin string) (map[string]any, error) {
	// dnf/yum check-update: exit 0 = no updates, 100 = updates available, anything else = a real error.
	out, code, err := o.exec(bin, "check-update")
	if err != nil {
		return nil, fmt.Errorf("%s read failed: %w", bin, err)
	}
	if code != 0 && code != 100 {
		return nil, fmt.Errorf("%s check-update exited %d", bin, code)
	}
	names, perr := parseDnfCheckUpdate(out)
	if perr != nil {
		return nil, perr
	}
	total, _ := o.countLines("rpm", "-qa")
	return patchPayload("rhel", names, total), nil
}

func (o OSPatch) readApk() (map[string]any, error) {
	// apk version -l '<' lists installed packages whose version is LESS than the available one (upgradable).
	out, code, err := o.exec("apk", "version", "-l", "<")
	if err != nil {
		return nil, fmt.Errorf("apk read failed: %w", err)
	}
	if code != 0 {
		return nil, fmt.Errorf("apk version exited %d", code)
	}
	names, perr := parseApkUpgradable(out)
	if perr != nil {
		return nil, perr
	}
	total, _ := o.countLines("apk", "info")
	return patchPayload("alpine", names, total), nil
}

// countLines runs a command and returns the number of non-empty output lines, best-effort (a count command
// that fails returns ok=false so the caller OMITS totalOsPackages rather than fabricating one).
func (o OSPatch) countLines(name string, args ...string) (int, bool) {
	out, code, err := o.exec(name, args...)
	if err != nil || code != 0 {
		return 0, false
	}
	n := 0
	for _, ln := range strings.Split(out, "\n") {
		if strings.TrimSpace(ln) != "" {
			n++
		}
	}
	return n, true
}

// patchPayload builds the signed-ready payload from parsed package names. status is "clean" when there are
// no available updates (a real, successfully-read clean -- the converter resolves prior findings on it) and
// "found" otherwise. totalOsPackages is included only when it was actually counted (total > 0), never
// fabricated. updates is a []string of package names (the shape the server converter + PII guard require).
func patchPayload(family string, names []string, total int) map[string]any {
	status := StatusClean
	if len(names) > 0 {
		status = StatusFound
	}
	p := map[string]any{
		"status":      status,
		"osFamily":    family,
		"updates":     names,
		"updateCount": len(names),
	}
	if total > 0 {
		p["totalOsPackages"] = total
	}
	return p
}

// ---- pure parsers (fixture-testable without a live package manager) --------------------------------------

// parseAptUpgradable parses `apt list --upgradable`. Each upgradable line is
//
//	<name>/<suite> <newver> <arch> [upgradable from: <oldver>]
//
// The package name is the token before the first "/". The "Listing..." header and blank lines are skipped.
// A non-empty output with no parseable "<name>/" line is a parse failure (unavailable), never an empty clean.
func parseAptUpgradable(out string) ([]string, error) {
	names := []string{}
	sawLine := false
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "Listing") || strings.HasPrefix(ln, "WARNING") {
			continue
		}
		sawLine = true
		slash := strings.Index(ln, "/")
		space := strings.Index(ln, " ")
		if slash <= 0 || space < 0 || slash > space {
			continue
		}
		if name := strings.TrimSpace(ln[:slash]); name != "" {
			names = append(names, name)
		}
	}
	if sawLine && len(names) == 0 {
		return nil, errors.New("apt output present but no upgradable package line could be parsed")
	}
	return names, nil
}

var dnfRepoLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._+-]*)\.[A-Za-z0-9_]+\s+\S+\s+\S+\s*$`)

// parseDnfCheckUpdate parses `dnf check-update` / `yum check-update`. Update lines are
//
//	<name>.<arch>   <version>   <repo>
//
// Header text, blank lines, and the "Obsoleting Packages" trailer are skipped. Name is the token before the
// final ".<arch>". An "Obsoleting" section ends the update list.
func parseDnfCheckUpdate(out string) ([]string, error) {
	names := []string{}
	for _, ln := range strings.Split(out, "\n") {
		t := strings.TrimSpace(ln)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "Obsoleting") {
			break // the trailer; not available updates
		}
		m := dnfRepoLine.FindStringSubmatch(t)
		if m == nil {
			continue // header / progress / non-package line
		}
		names = append(names, m[1])
	}
	return names, nil
}

var apkVersionLine = regexp.MustCompile(`^(\S+?)-[^-\s]+-r\d+\s+<\s+\S+`)

// parseApkUpgradable parses `apk version -l '<'`. Upgradable lines are
//
//	<name>-<version>-r<rel> < <newver>
//
// The "Installed:" / "world:" header lines are skipped. The package NAME is everything before the trailing
// -<version>-r<rel>. A non-empty body with no parseable upgradable line is a parse failure (unavailable).
func parseApkUpgradable(out string) ([]string, error) {
	names := []string{}
	sawBody := false
	for _, ln := range strings.Split(out, "\n") {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "Installed:") || strings.HasPrefix(t, "world:") || strings.HasPrefix(t, "WARNING") {
			continue
		}
		sawBody = true
		m := apkVersionLine.FindStringSubmatch(t)
		if m == nil {
			continue
		}
		if m[1] != "" {
			names = append(names, m[1])
		}
	}
	if sawBody && len(names) == 0 {
		return nil, errors.New("apk output present but no upgradable package line could be parsed")
	}
	return names, nil
}
