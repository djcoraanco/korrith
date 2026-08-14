package collect

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strings"
)

// FileIntegrity is the file-integrity capability reader (host-compromise S1) -- the "which files" core. For a
// WordPress webroot it compares every core file on disk against the authoritative upstream MD5 checksums
// (fetched via the Korrith proxy, so the agent stays single-destination) and flags any file that differs, is
// missing, or is an UNEXPECTED extra in a core directory (the dropped-webshell signal).
//
// It emits the exact shape the server's fileIntegrityFindings converter consumes:
//
//	{ status, modified: []string (SORTED rel paths), modifiedCount, checkedFiles, coreVersion }
//
// modified is a STRING ARRAY of paths -- the ingest PII guard rejects arrays of objects. PATHS ONLY: file
// contents are hashed locally (streamed) and discarded; a hash is never sent, a path is a location not content.
//
// THREE-STATE HONESTY (routed through Collect's unavailable choke point):
//   - UNAVAILABLE (Read returns an error): no webroot, not WordPress, cannot read $wp_version, the checksum
//     proxy fetch failed, a core file could not be hashed (permission), or the extras walk hit a cap. "I could
//     not check" is NEVER "clean".
//   - FOUND: >=1 file differs/missing/unexpected -> status=found, the named paths. Reported even if the scan
//     was partial (under-reporting a real tamper is safe; the finding is genuine).
//   - CLEAN: every listed core file hashed and matched, no unexpected files, nothing skipped -> status=clean
//     (an earned clean; the converter resolves prior findings on it).
//
// SCOPE: core only -- the checksum-listed files plus the wp-admin/ and wp-includes/ trees. ALL of wp-content/
// (uploads, cache, themes, plugins) is out of scope, so legitimately-changing content never false-positives.
type FileIntegrity struct {
	webroot        string
	locale         string
	fetchChecksums func(version, locale string) (map[string]string, error)
	// Seams (nil/zero -> real): fsys defaults to os.DirFS(webroot); the caps bound the walk + per-file hash.
	fsys     fs.FS
	maxFiles int
	maxBytes int64
}

// NewFileIntegrity builds the reader for a webroot with an injected checksum fetcher (the Korrith proxy call).
// Tests inject fsys + a fake fetcher to exercise every honesty path without a live WordPress or network.
func NewFileIntegrity(webroot string, fetch func(version, locale string) (map[string]string, error)) FileIntegrity {
	return FileIntegrity{webroot: webroot, locale: "en_US", fetchChecksums: fetch, maxFiles: 50000, maxBytes: 64 << 20}
}

func (FileIntegrity) Capability() string { return "file-integrity" }

func (f FileIntegrity) files() int64 { return int64(f.maxFiles) }

func (f FileIntegrity) rootFS() (fs.FS, error) {
	if f.fsys != nil {
		return f.fsys, nil
	}
	if strings.TrimSpace(f.webroot) == "" {
		return nil, errors.New("no webroot configured (set -webroot); file-integrity cannot check what it cannot locate")
	}
	return os.DirFS(f.webroot), nil
}

func (f FileIntegrity) Read() (map[string]any, error) {
	fsys, err := f.rootFS()
	if err != nil {
		return nil, err // no webroot -> unavailable
	}
	// Detect WordPress + read the core version. A non-WordPress webroot cannot be asserted clean.
	vb, err := fs.ReadFile(fsys, "wp-includes/version.php")
	if err != nil {
		return nil, fmt.Errorf("not a WordPress webroot (cannot read wp-includes/version.php): %w", err)
	}
	version, err := parseWPVersion(string(vb))
	if err != nil {
		return nil, err
	}
	if f.fetchChecksums == nil {
		return nil, errors.New("no checksum source configured")
	}
	checksums, err := f.fetchChecksums(version, f.locale)
	if err != nil {
		return nil, fmt.Errorf("core checksums unavailable for %s: %w", version, err)
	}
	if len(checksums) == 0 {
		return nil, errors.New("core checksums empty; cannot verify (never a fabricated clean)")
	}

	modifiedSet := map[string]bool{}
	incomplete := false
	checked := 0

	// 1. Every listed core file must match its published MD5. Missing or type-changed = tamper (a positive
	//    signal, counted as modified); a file we could not hash (permission, too large) = incomplete.
	for path, want := range checksums {
		info, serr := fs.Stat(fsys, path)
		if serr != nil {
			if errors.Is(serr, fs.ErrNotExist) {
				modifiedSet[path] = true // a listed core file is missing (deleted) -- tamper
			} else {
				incomplete = true // could not stat -> could not verify this file
			}
			continue
		}
		if !info.Mode().IsRegular() {
			modifiedSet[path] = true // a core file replaced by a dir/symlink/device -- tamper
			continue
		}
		if info.Size() > f.maxBytes {
			incomplete = true // too large to hash within the cap -> could not verify
			continue
		}
		got, herr := hashFileMD5(fsys, path)
		if herr != nil {
			incomplete = true // could not read/hash -> could not verify
			continue
		}
		checked++
		if !strings.EqualFold(got, want) {
			modifiedSet[path] = true
		}
	}

	// 2. Scan the core directories for UNEXPECTED files not in the manifest (the dropped-webshell signal).
	//    wp-content is never walked. Symlinks are not followed. A cap hit means the scan was partial.
	for _, dir := range []string{"wp-admin", "wp-includes"} {
		capHit, werr := f.scanExtras(fsys, dir, checksums, modifiedSet)
		if werr != nil || capHit {
			incomplete = true
		}
	}

	modified := sortedKeys(modifiedSet)

	if len(modified) > 0 {
		// FOUND: a real tamper indicator. Report the named paths even if the scan was partial -- a genuine
		// finding must not be suppressed by an unrelated unreadable file.
		return map[string]any{
			"status":        StatusFound,
			"modified":      modified,
			"modifiedCount": len(modified),
			"checkedFiles":  checked,
			"coreVersion":   version,
		}, nil
	}
	if incomplete {
		// Found nothing AND could not fully check -> cannot assert clean (unavailable, not a partial clean).
		return nil, errors.New("could not fully verify the core (a file was unreadable or the scan hit a cap); no clean bill implied")
	}
	// CLEAN: checked every listed file, all matched, no unexpected files, nothing skipped.
	return map[string]any{
		"status":        StatusClean,
		"modified":      []string{},
		"modifiedCount": 0,
		"checkedFiles":  checked,
		"coreVersion":   version,
	}, nil
}

// scanExtras walks a core directory and flags any regular file whose path is NOT in the checksum manifest as
// an unexpected extra (an injection). Symlinks are not followed (WalkDir does not descend them) and are never
// flagged. Returns capHit when the file cap is exceeded (the scan was partial) and any walk error.
func (f FileIntegrity) scanExtras(fsys fs.FS, dir string, checksums map[string]string, modifiedSet map[string]bool) (bool, error) {
	if _, statErr := fs.Stat(fsys, dir); statErr != nil {
		return false, nil // no such core dir: the listed-file loop already covers what the manifest expects
	}
	var walked int64
	capHit := false
	var walkErr error
	err := fs.WalkDir(fsys, dir, func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			walkErr = e
			return nil // record and continue; do not abort the whole walk on one bad entry
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil // never follow/flag a symlink or a non-regular file
		}
		walked++
		if walked > f.files() {
			capHit = true
			return fs.SkipAll
		}
		if _, ok := checksums[p]; !ok {
			modifiedSet[p] = true // an unexpected file in a core directory -- injection indicator
		}
		return nil
	})
	if err != nil {
		walkErr = err
	}
	return capHit, walkErr
}

// hashFileMD5 streams a file through MD5 and returns the hex digest. The contents are hashed and DISCARDED --
// never buffered whole beyond the hash, never emitted.
func hashFileMD5(fsys fs.FS, path string) (string, error) {
	fp, err := fsys.Open(path)
	if err != nil {
		return "", err
	}
	defer fp.Close()
	h := md5.New()
	if _, err := io.Copy(h, fp); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

var wpVersionSingle = regexp.MustCompile(`\$wp_version\s*=\s*'([^']+)'`)
var wpVersionDouble = regexp.MustCompile(`\$wp_version\s*=\s*"([^"]+)"`)

// parseWPVersion reads $wp_version from wp-includes/version.php (single or double quoted). Pure + testable.
func parseWPVersion(content string) (string, error) {
	if m := wpVersionSingle.FindStringSubmatch(content); m != nil && m[1] != "" {
		return m[1], nil
	}
	if m := wpVersionDouble.FindStringSubmatch(content); m != nil && m[1] != "" {
		return m[1], nil
	}
	return "", errors.New("could not read $wp_version from wp-includes/version.php")
}

// sortedKeys returns the map keys sorted, for deterministic canonical output (canonical.Marshal does NOT sort
// array elements, so the same drift must be emitted in the same order to produce byte-identical evidence).
func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
