package collect

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/G360Pmk/Korrith/agent/internal/canonical"
)

// md5hex is the published-checksum value for a file's contents.
func md5hex(s string) string { h := md5.Sum([]byte(s)); return hex.EncodeToString(h[:]) }

// A minimal fake WordPress webroot: version.php + two core files, with matching published checksums.
func wpFS(files map[string]string) fstest.MapFS {
	m := fstest.MapFS{}
	for p, c := range files {
		m[p] = &fstest.MapFile{Data: []byte(c)}
	}
	return m
}

const versionPHP = "<?php\n$wp_version = '6.4.2';\n"

// baselineFS + its matching checksum manifest (the CLEAN state).
func baselineFSAndChecksums() (fstest.MapFS, map[string]string) {
	files := map[string]string{
		"wp-includes/version.php": versionPHP,
		"wp-admin/index.php":      "<?php // admin\n",
		"wp-includes/pluggable.php": "<?php // pluggable\n",
	}
	fsys := wpFS(files)
	checks := map[string]string{
		"wp-includes/version.php":   md5hex(versionPHP),
		"wp-admin/index.php":        md5hex(files["wp-admin/index.php"]),
		"wp-includes/pluggable.php": md5hex(files["wp-includes/pluggable.php"]),
	}
	return fsys, checks
}

func fixedFetcher(checks map[string]string) func(string, string) (map[string]string, error) {
	return func(version, locale string) (map[string]string, error) { return checks, nil }
}

func errFetcher() func(string, string) (map[string]string, error) {
	return func(version, locale string) (map[string]string, error) { return nil, errors.New("proxy checksums unavailable (status 502)") }
}

func fiWith(fsys fs.FS, fetch func(string, string) (map[string]string, error)) FileIntegrity {
	f := NewFileIntegrity("/unused", fetch)
	f.fsys = fsys
	return f
}

// openErrorFS wraps a MapFS but makes one path fail on Open (a permission-denied core file) while Stat still
// succeeds -- so the file is NOT treated as missing (not a modification) but CANNOT be hashed (incomplete).
type openErrorFS struct {
	fstest.MapFS
	failOpen string
}

func (f openErrorFS) Open(name string) (fs.File, error) {
	if name == f.failOpen {
		return nil, &fs.PathError{Op: "open", Path: name, Err: errors.New("permission denied")}
	}
	return f.MapFS.Open(name)
}

// ---- TEST a: every can't-check path -> UNAVAILABLE (asserted NOT clean/found) ----

func TestFI_NoWebrootUnavailable(t *testing.T) {
	p := Collect(NewFileIntegrity("", fixedFetcher(nil))) // empty webroot, no fsys seam
	assertUnavailable(t, p, "no webroot")
}

func TestFI_NotWordPressUnavailable(t *testing.T) {
	fsys := wpFS(map[string]string{"index.html": "<html>not wp</html>"}) // no wp-includes/version.php
	p := Collect(fiWith(fsys, fixedFetcher(map[string]string{})))
	assertUnavailable(t, p, "not WordPress")
}

func TestFI_ProxyFetchFailsUnavailable(t *testing.T) {
	fsys, _ := baselineFSAndChecksums()
	p := Collect(fiWith(fsys, errFetcher())) // checksum proxy failed -> MUST NOT read clean
	assertUnavailable(t, p, "proxy fetch failed")
}

func TestFI_EmptyChecksumsUnavailable(t *testing.T) {
	fsys, _ := baselineFSAndChecksums()
	// An empty checksum map returned as success would let the collector hash nothing and match nothing --
	// a false clean. The collector must treat it as unavailable.
	p := Collect(fiWith(fsys, fixedFetcher(map[string]string{})))
	assertUnavailable(t, p, "empty checksums")
}

func TestFI_HashPermissionErrorUnavailable(t *testing.T) {
	fsys, checks := baselineFSAndChecksums()
	// A listed core file that Stat says exists (regular) but cannot be opened/hashed (permission). All other
	// files match -> no modification found, but the core was NOT fully verified -> unavailable, never a
	// partial clean.
	wrapped := openErrorFS{MapFS: fsys, failOpen: "wp-includes/pluggable.php"}
	p := Collect(fiWith(wrapped, fixedFetcher(checks)))
	assertUnavailable(t, p, "hash permission error")
}

func TestFI_CapExceededUnavailable(t *testing.T) {
	fsys, checks := baselineFSAndChecksums()
	// Add many unexpected files under wp-includes and set the cap to 1 so the extras scan is partial. With no
	// real modification found (the extras become modifications actually) -- so instead: cap hit with NO drift.
	// Use a clean baseline + a tiny cap so the extras walk of the (in-manifest) files trips the cap before
	// confirming completeness -> incomplete -> unavailable.
	f := fiWith(fsys, fixedFetcher(checks))
	f.maxFiles = 0 // any extras-walk entry trips the cap
	// Add an EXTRA non-manifest file so the walk has something to hit the cap on, but flag it BEFORE the cap?
	// With maxFiles 0 the very first walked file trips capHit -> incomplete. It is in-manifest (pluggable),
	// so no modification is recorded; incomplete + no drift -> unavailable.
	p := Collect(f)
	assertUnavailable(t, p, "cap exceeded")
}

// ---- TEST b: a modified core file -> FOUND + the exact path ----

func TestFI_ModifiedCoreFileFound(t *testing.T) {
	fsys, checks := baselineFSAndChecksums()
	fsys["wp-includes/pluggable.php"] = &fstest.MapFile{Data: []byte("<?php // TAMPERED backdoor\n")} // hash now differs
	p := Collect(fiWith(fsys, fixedFetcher(checks)))
	assertFound(t, p, "wp-includes/pluggable.php")
}

func TestFI_MissingCoreFileFound(t *testing.T) {
	fsys, checks := baselineFSAndChecksums()
	delete(fsys, "wp-admin/index.php") // a listed core file deleted = tamper
	p := Collect(fiWith(fsys, fixedFetcher(checks)))
	assertFound(t, p, "wp-admin/index.php")
}

// ---- TEST c: an unexpected file in a core dir -> FOUND (dropped-webshell) ----

func TestFI_UnexpectedFileInCoreDirFound(t *testing.T) {
	fsys, checks := baselineFSAndChecksums()
	fsys["wp-includes/evil-shell.php"] = &fstest.MapFile{Data: []byte("<?php system($_GET['c']); ")} // not in manifest
	p := Collect(fiWith(fsys, fixedFetcher(checks)))
	assertFound(t, p, "wp-includes/evil-shell.php")
}

// ---- TEST d: all-match -> honest CLEAN (distinct from unavailable) ----

func TestFI_AllMatchClean(t *testing.T) {
	fsys, checks := baselineFSAndChecksums()
	p := Collect(fiWith(fsys, fixedFetcher(checks)))
	if p["status"] != StatusClean {
		t.Fatalf("all-match: status = %v, want clean (earned)", p["status"])
	}
	if p["status"] == StatusUnavailable {
		t.Fatalf("all-match must be CLEAN, not unavailable")
	}
	if p["modifiedCount"] != 0 {
		t.Fatalf("clean: modifiedCount = %v, want 0", p["modifiedCount"])
	}
	if p["coreVersion"] != "6.4.2" {
		t.Fatalf("clean: coreVersion = %v, want 6.4.2", p["coreVersion"])
	}
}

// ---- TEST e: a changed wp-content/uploads file -> NOT flagged (scope excludes it) ----

func TestFI_UploadsChangeNotFlagged(t *testing.T) {
	fsys, checks := baselineFSAndChecksums()
	fsys["wp-content/uploads/2026/07/photo.jpg"] = &fstest.MapFile{Data: []byte("a legitimately changed upload")}
	fsys["wp-content/cache/blob.php"] = &fstest.MapFile{Data: []byte("<?php // a cache file, not core")}
	p := Collect(fiWith(fsys, fixedFetcher(checks)))
	if p["status"] != StatusClean {
		t.Fatalf("wp-content change should NOT affect core integrity: status = %v, want clean", p["status"])
	}
}

// ---- TEST f: determinism -- same drift yields byte-identical canonical output (sorted) + canonicalizes ----

func TestFI_DeterministicSortedCanonical(t *testing.T) {
	build := func() map[string]any {
		fsys, checks := baselineFSAndChecksums()
		fsys["wp-includes/zeta.php"] = &fstest.MapFile{Data: []byte("z")}   // unexpected
		fsys["wp-admin/alpha.php"] = &fstest.MapFile{Data: []byte("a")}     // unexpected
		fsys["wp-includes/pluggable.php"] = &fstest.MapFile{Data: []byte("<?php // mod\n")} // modified
		return Collect(fiWith(fsys, fixedFetcher(checks)))
	}
	c1, err := canonical.Marshal(build())
	if err != nil {
		t.Fatalf("payload does not canonicalize: %v", err)
	}
	c2, _ := canonical.Marshal(build())
	if c1 != c2 {
		t.Fatalf("same drift produced different canonical output:\n%s\n%s", c1, c2)
	}
	// The modified list must be sorted (canonical does not sort arrays).
	mods := build()["modified"].([]string)
	for i := 1; i < len(mods); i++ {
		if mods[i-1] > mods[i] {
			t.Fatalf("modified not sorted: %v", mods)
		}
	}
	if len(mods) != 3 {
		t.Fatalf("expected 3 drift paths, got %v", mods)
	}
}

// ---- TEST g: no CONTENTS -- the payload carries only paths, no field holds file bytes/hashes ----

func TestFI_NoFileContentsInPayload(t *testing.T) {
	fsys, checks := baselineFSAndChecksums()
	secret := "<?php // SUPER_SECRET_MARKER_9f3 tampered\n"
	fsys["wp-includes/pluggable.php"] = &fstest.MapFile{Data: []byte(secret)}
	p := Collect(fiWith(fsys, fixedFetcher(checks)))
	blob, _ := canonical.Marshal(p)
	if strings.Contains(blob, "SUPER_SECRET_MARKER_9f3") {
		t.Fatalf("payload leaked file CONTENTS -- only paths may be emitted: %s", blob)
	}
	// The modified value is a []string of paths, not objects (the ingest PII guard requires this).
	if _, ok := p["modified"].([]string); !ok {
		t.Fatalf("modified is %T, want []string (paths only, no {path,hash} objects)", p["modified"])
	}
	// And the tampered PATH is present (paths ARE emitted; contents are NOT).
	if !strings.Contains(blob, "wp-includes/pluggable.php") {
		t.Fatalf("the tampered path should be named in the payload")
	}
}

// ---- helpers ----

func assertUnavailable(t *testing.T, p map[string]any, label string) {
	t.Helper()
	if p["status"] != StatusUnavailable {
		t.Fatalf("%s: status = %v, want unavailable", label, p["status"])
	}
	if p["status"] == StatusClean || p["status"] == StatusFound {
		t.Fatalf("%s produced %v -- forbidden; a can't-check is UNAVAILABLE, never clean/found", label, p["status"])
	}
	if _, hasErr := p["error"]; !hasErr {
		t.Fatalf("%s: unavailable payload should carry an error reason", label)
	}
}

func assertFound(t *testing.T, p map[string]any, wantPath string) {
	t.Helper()
	if p["status"] != StatusFound {
		t.Fatalf("want found for %s, got status %v", wantPath, p["status"])
	}
	mods, ok := p["modified"].([]string)
	if !ok {
		t.Fatalf("modified is %T, want []string", p["modified"])
	}
	found := false
	for _, m := range mods {
		if m == wantPath {
			found = true
		}
	}
	if !found {
		t.Fatalf("modified %v does not name the tampered path %q", mods, wantPath)
	}
}
