package collect

import (
	"errors"
	"strings"
	"testing"

	"github.com/G360Pmk/Korrith/agent/internal/canonical"
)

// erroringReader always fails to read -- the canonical "cannot read" case.
type erroringReader struct{}

func (erroringReader) Capability() string { return "os-patch" }
func (erroringReader) Read() (map[string]any, error) {
	return nil, errors.New("dpkg not found on PATH")
}

// cleanClaimingReader is a MISBEHAVING reader that returns clean on failure. Collect must
// still not let a clean through when Read errors -- but here Read does not error, it lies.
// This guards the OTHER direction: a reader that returns a valid clean IS honored (that is
// the reader's job to only do on a real read). We assert Collect passes an explicit clean
// through, so the honesty guarantee rests on readers erroring rather than clean-on-failure.
type cleanReader struct{}

func (cleanReader) Capability() string            { return "os-patch" }
func (cleanReader) Read() (map[string]any, error) { return map[string]any{"status": StatusClean}, nil }

// statuslessReader returns a payload with no status -- must be treated as unavailable.
type statuslessReader struct{}

func (statuslessReader) Capability() string            { return "os-patch" }
func (statuslessReader) Read() (map[string]any, error) { return map[string]any{"updateCount": 0}, nil }

// TestErrorEmitsUnavailableNeverClean: THE core honesty guarantee. A reader returning an
// error yields status=unavailable, and never clean.
func TestErrorEmitsUnavailableNeverClean(t *testing.T) {
	p := Collect(erroringReader{})
	if p["status"] != StatusUnavailable {
		t.Fatalf("errored read: status = %v, want unavailable", p["status"])
	}
	if p["status"] == StatusClean {
		t.Fatalf("errored read produced a CLEAN -- forbidden")
	}
	if _, hasErr := p["error"]; !hasErr {
		t.Fatalf("unavailable payload should carry an error reason")
	}
}

// TestStatuslessTreatedUnavailable: a payload with no explicit status is unavailable, not
// assumed clean.
func TestStatuslessTreatedUnavailable(t *testing.T) {
	p := Collect(statuslessReader{})
	if p["status"] != StatusUnavailable {
		t.Fatalf("statusless read: status = %v, want unavailable", p["status"])
	}
}

// TestExplicitCleanHonored: an explicit, successful clean read is passed through (that is a
// real passing re-scan, which the server treats as resolving prior findings).
func TestExplicitCleanHonored(t *testing.T) {
	p := Collect(cleanReader{})
	if p["status"] != StatusClean {
		t.Fatalf("explicit clean read: status = %v, want clean", p["status"])
	}
}

// ---- Stage 0: the REAL os-patch collector ---------------------------------------------------------------

// Real command output samples (fixtures), so the parsers are tested without a live package manager.
const aptSample = `Listing...
curl/jammy-security 7.81.0-1ubuntu1.15 amd64 [upgradable from: 7.81.0-1ubuntu1.13]
libssl3/jammy-security 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.12]
openssl/jammy-updates 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.12]
`

const dnfSample = `Last metadata expiration check: 0:12:34 ago on Mon 01 Jul 2026.

curl.x86_64                     7.76.1-23.el9_3.2            baseos
openssl-libs.x86_64             1:3.0.7-24.el9_3            baseos

Obsoleting Packages
grub2-tools.x86_64              1:2.06-61.el9               appstream
`

const apkSample = `Installed:                                Available:
busybox-1.35.0-r17 < 1.35.0-r29
curl-7.80.0-r0 < 7.80.0-r2
ssl_client-1.35.0-r17 < 1.35.0-r29
`

// injected constructs an OSPatch whose seams are faked: `present` are the managers found on PATH, and
// `out`/`code`/`err` are what any exec returns. This drives Read() deterministically with no real manager.
func injected(present []string, out string, code int, err error) OSPatch {
	set := map[string]bool{}
	for _, p := range present {
		set[p] = true
	}
	return OSPatch{
		lookPath: func(name string) (string, error) {
			if set[name] {
				return "/usr/bin/" + name, nil
			}
			return "", errors.New("not found")
		},
		run: func(name string, args ...string) (string, int, error) { return out, code, err },
	}
}

// TestParseAptUpgradable: the apt parser extracts package NAMES (before the "/"), skipping the header.
func TestParseAptUpgradable(t *testing.T) {
	names, err := parseAptUpgradable(aptSample)
	if err != nil {
		t.Fatalf("apt parse err: %v", err)
	}
	if got := strings.Join(names, ","); got != "curl,libssl3,openssl" {
		t.Fatalf("apt names = %q, want curl,libssl3,openssl", got)
	}
}

// TestParseDnfCheckUpdate: the dnf parser extracts names before ".<arch>", stops at "Obsoleting".
func TestParseDnfCheckUpdate(t *testing.T) {
	names, err := parseDnfCheckUpdate(dnfSample)
	if err != nil {
		t.Fatalf("dnf parse err: %v", err)
	}
	if got := strings.Join(names, ","); got != "curl,openssl-libs" {
		t.Fatalf("dnf names = %q, want curl,openssl-libs (grub2-tools is in the Obsoleting trailer, excluded)", got)
	}
}

// TestParseApkUpgradable: the apk parser strips the -<version>-r<rel> suffix to the package name.
func TestParseApkUpgradable(t *testing.T) {
	names, err := parseApkUpgradable(apkSample)
	if err != nil {
		t.Fatalf("apk parse err: %v", err)
	}
	if got := strings.Join(names, ","); got != "busybox,curl,ssl_client" {
		t.Fatalf("apk names = %q, want busybox,curl,ssl_client", got)
	}
}

// TestOSPatchNoManagerUnavailable: THE honesty proof. No supported manager on PATH -> Read errors -> Collect
// emits status=unavailable, NEVER clean, and NEVER the old stub's fabricated {openssl,libc6,curl,412}.
func TestOSPatchNoManagerUnavailable(t *testing.T) {
	p := Collect(injected(nil, "", 0, nil))
	if p["status"] != StatusUnavailable {
		t.Fatalf("no-manager: status = %v, want unavailable", p["status"])
	}
	if p["status"] == StatusClean || p["status"] == StatusFound {
		t.Fatalf("no-manager produced a %v -- forbidden; a host whose patch posture cannot be read is UNAVAILABLE", p["status"])
	}
	// The stub fabrication must be gone: no package list, no fake counts.
	if _, hasUpdates := p["updates"]; hasUpdates {
		t.Fatalf("no-manager payload carried an updates list -- the fabrication is not removed: %v", p)
	}
	if p["updateCount"] == 3 || p["totalOsPackages"] == 412 {
		t.Fatalf("no-manager payload carried the old stub counts (3/412) -- fabrication not removed")
	}
}

// TestOSPatchParseFailureUnavailable: a present manager whose output is garbage -> parse errors -> unavailable,
// never a partial or fabricated finding.
func TestOSPatchParseFailureUnavailable(t *testing.T) {
	p := Collect(injected([]string{"apt"}, "this is not apt output at all", 0, nil))
	if p["status"] != StatusUnavailable {
		t.Fatalf("parse-failure: status = %v, want unavailable", p["status"])
	}
	if _, hasErr := p["error"]; !hasErr {
		t.Fatalf("parse-failure unavailable payload should carry an error reason")
	}
}

// TestOSPatchReadFailureUnavailable: the exec itself failing to start (manager present per lookPath but the
// run errors) -> unavailable.
func TestOSPatchReadFailureUnavailable(t *testing.T) {
	p := Collect(injected([]string{"apt"}, "", -1, errors.New("exec: permission denied")))
	if p["status"] != StatusUnavailable {
		t.Fatalf("read-failure: status = %v, want unavailable", p["status"])
	}
}

// TestOSPatchHappyPathShape: a real apt read parses to the exact server-converter shape (status found +
// osFamily + updates []string of package names + updateCount), and the payload canonicalizes byte-safely.
func TestOSPatchHappyPathShape(t *testing.T) {
	p := Collect(injected([]string{"apt"}, aptSample, 0, nil))
	if p["status"] != StatusFound {
		t.Fatalf("happy: status = %v, want found", p["status"])
	}
	if p["osFamily"] != "debian" {
		t.Fatalf("happy: osFamily = %v, want debian", p["osFamily"])
	}
	updates, ok := p["updates"].([]string)
	if !ok {
		t.Fatalf("happy: updates is %T, want []string (a string array of package names -- objects are rejected by the ingest PII guard)", p["updates"])
	}
	if strings.Join(updates, ",") != "curl,libssl3,openssl" {
		t.Fatalf("happy: updates = %v, want the real parsed names, not a constant (proves no fabrication)", updates)
	}
	if p["updateCount"] != 3 {
		t.Fatalf("happy: updateCount = %v, want 3", p["updateCount"])
	}
	// CANONICAL: the payload must canonicalize (ASCII keys, JSON-safe values) -- Collect would have
	// downgraded it to unavailable otherwise, so status=found here already proves it, but assert directly.
	if _, err := canonical.Marshal(p); err != nil {
		t.Fatalf("happy: payload does not canonicalize: %v", err)
	}
}

// TestOSPatchCleanRead: a successful read with no upgradable packages is an HONEST clean (found -> resolves
// prior findings), distinct from unavailable.
func TestOSPatchCleanRead(t *testing.T) {
	p := Collect(injected([]string{"apt"}, "Listing...\n", 0, nil))
	if p["status"] != StatusClean {
		t.Fatalf("clean read: status = %v, want clean (no upgradable packages, successfully read)", p["status"])
	}
	if p["updateCount"] != 0 {
		t.Fatalf("clean read: updateCount = %v, want 0", p["updateCount"])
	}
}
