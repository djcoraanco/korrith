package collect

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ProcessAnomaly is the log/process anomaly reader (host-compromise S3) -- the "suspicious activity" signal.
// Two sub-signals, both ANTI-FALSE-POSITIVE by construction (no baseline-diff, so a normal host reads clean):
//   (a) a webshell-pattern scan of web-writable directories (the dirs S1's core checksum scan EXCLUDES, e.g.
//       wp-content/uploads -- the classic drop zone), using conservative signatures;
//   (b) a listening-port + process snapshot matched ONLY against a vendored known-bad list (C2/miner ports
//       and process names). The full snapshot is informational context, never a baseline "everything is new".
//
// PII / no contents: a webshell hit reports "basename (pattern-name)" -- NEVER the matched line or contents; a
// port reports "port N (listener)"; a process reports its NAME only (from /proc/[pid]/comm, NEVER
// /proc/[pid]/cmdline, which carries arguments and secrets). All signals are STRING ARRAYS (the ingest PII
// guard rejects arrays of objects), sorted for byte-identical canonical output.
//
// THREE-STATE HONESTY (via Collect's unavailable choke point), with S1-style partial handling:
//   - FOUND: any sub-signal matched (a webshell, a known-bad port, or a known-bad process) -> report it, even
//     if another sub-signal could not run (a real signal is never suppressed by an unrelated read failure).
//   - CLEAN: at least one sub-signal ran and NONE matched, and nothing was left unchecked -> earned clean.
//   - UNAVAILABLE: nothing could be read (no /proc, no readable web dir, none configured, a cap hit) and no
//     match was found -> "could not check" is never "clean".
type ProcessAnomaly struct {
	webDirs  []string
	maxBytes int64
	maxFiles int
	// Seams (nil -> real): so every path tests without a live host, real /proc, or a real filesystem.
	listWebFiles func(dir string) ([]webFile, error)
	listPorts    func() ([]int, error)
	listProcs    func() ([]string, error)
}

type webFile struct {
	path    string
	content []byte
}

// NewProcessAnomaly builds the reader for the given web-writable dirs (may be empty -- then only the
// port/process snapshot runs). Seams default to the real /proc + filesystem implementations.
func NewProcessAnomaly(webDirs []string) ProcessAnomaly {
	return ProcessAnomaly{webDirs: webDirs, maxBytes: 2 << 20, maxFiles: 20000}
}

func (ProcessAnomaly) Capability() string { return "process-anomaly" }

// ============================ THE VENDORED KNOWN-BAD LIST (one place, easy to extend) ============================
// Conservative and documented. A normal host matches none of these, so it reads CLEAN (no baseline needed).

var knownBadPorts = map[int]string{
	4444:  "Metasploit default",
	1337:  "common backdoor",
	6667:  "IRC command-and-control",
	6697:  "IRC C2 over TLS",
	31337: "elite backdoor",
	3333:  "crypto-miner pool",
	5555:  "miner or exposed ADB",
	7777:  "miner or backdoor",
	14444: "crypto-miner pool",
	14433: "crypto-miner pool",
}

var knownBadProcs = map[string]bool{
	"xmrig": true, "minerd": true, "cpuminer": true, "cnrig": true, "ccminer": true, "xmr-stak": true,
	"kinsing": true, "kdevtmpfsi": true, "kthreaddi": true, "kworkerds": true, "tsm": true, "dbused": true,
}

// Webshell signatures: near-zero false positive. The pattern NAME (a constant) is reported, never the match.
type wsPattern struct {
	name string
	re   *regexp.Regexp
}

var webshellPatterns = []wsPattern{
	{"eval+base64_decode", regexp.MustCompile(`(?i)eval\s*\(\s*base64_decode\s*\(`)},
	{"eval-of-input", regexp.MustCompile(`(?i)eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE|SERVER)`)},
	{"exec-of-input", regexp.MustCompile(`(?i)(system|shell_exec|passthru|popen|proc_open)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)`)},
	{"assert-of-input", regexp.MustCompile(`(?i)assert\s*\(\s*\$_(POST|GET|REQUEST)`)},
	{"preg_replace-e-modifier", regexp.MustCompile(`(?i)preg_replace\s*\(\s*['"][^'"]*/e['"]`)},
}

var knownWebshellNames = map[string]bool{
	"c99.php": true, "r57.php": true, "wso.php": true, "b374k.php": true, "c100.php": true, "shell.php": true,
}

// A file whose extension is NOT executable-PHP but whose content carries a PHP open tag is a disguised shell.
var nonPhpUploadExt = map[string]bool{".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".pdf": true, ".txt": true, ".ico": true, ".svg": true}

// matchWebshell returns the matched pattern name (a constant), or "" for no match. Reads content, reports only
// the pattern name -- the file contents are NEVER returned.
func matchWebshell(basename string, content []byte) string {
	if knownWebshellNames[strings.ToLower(basename)] {
		return "known-shell-filename"
	}
	for _, p := range webshellPatterns {
		if p.re.Match(content) {
			return p.name
		}
	}
	if ext := strings.ToLower(filepath.Ext(basename)); nonPhpUploadExt[ext] && phpOpenTag.Match(content) {
		return "php-in-non-php-file"
	}
	return ""
}

var phpOpenTag = regexp.MustCompile(`(?i)<\?php`)

// ================================================================================================================

func (m ProcessAnomaly) webFiles(dir string) ([]webFile, error) {
	if m.listWebFiles != nil {
		return m.listWebFiles(dir)
	}
	out := []webFile{}
	n := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil // never follow/read a symlink
		}
		n++
		if n > m.maxFiles {
			return errors.New("web-writable directory exceeds the file scan cap; could not fully check")
		}
		info, ierr := d.Info()
		if ierr != nil || info.Size() > m.maxBytes {
			return nil // skip oversized/unreadable individual files (not a whole-scan failure)
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		out = append(out, webFile{path: p, content: b})
		return nil
	})
	return out, err
}

func (m ProcessAnomaly) ports() ([]int, error) {
	if m.listPorts != nil {
		return m.listPorts()
	}
	seen := map[int]bool{}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue // one family missing is fine; both missing -> empty + no error (handled by caller as ranOK)
		}
		for _, p := range parseProcNetTCP(string(b)) {
			seen[p] = true
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	return out, nil
}

func (m ProcessAnomaly) procs() ([]string, error) {
	if m.listProcs != nil {
		return m.listProcs()
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue // not a pid dir
		}
		// /proc/<pid>/comm is the process NAME only -- never /proc/<pid>/cmdline (arguments/secrets).
		b, rerr := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		if rerr != nil {
			continue
		}
		if name := strings.TrimSpace(string(b)); name != "" {
			out = append(out, name)
		}
	}
	return out, nil
}

func (m ProcessAnomaly) Read() (map[string]any, error) {
	webshells := []string{}
	webRan, webErr := false, false
	for _, dir := range m.webDirs {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		files, err := m.webFiles(dir)
		if err != nil {
			webErr = true // a dir that could not be scanned (missing, permission, cap) -> partial
			continue
		}
		webRan = true
		for _, f := range files {
			if pat := matchWebshell(filepath.Base(f.path), f.content); pat != "" {
				webshells = append(webshells, filepath.Base(f.path)+" ("+pat+")")
			}
		}
	}

	badPorts := []string{}
	listening := []string{}
	portRows, perr := m.ports()
	portsRan := perr == nil
	if portsRan {
		for _, p := range portRows {
			listening = append(listening, "port "+strconv.Itoa(p))
			if name, bad := knownBadPorts[p]; bad {
				badPorts = append(badPorts, "port "+strconv.Itoa(p)+" ("+name+")")
			}
		}
	}

	badProcs := []string{}
	procRows, prerr := m.procs()
	procsRan := prerr == nil
	if procsRan {
		for _, name := range procRows {
			if knownBadProcs[strings.ToLower(strings.TrimSpace(name))] {
				badProcs = append(badProcs, name)
			}
		}
	}

	sort.Strings(webshells)
	sort.Strings(badPorts)
	sort.Strings(badProcs)
	sort.Strings(listening)

	found := len(webshells) > 0 || len(badPorts) > 0 || len(badProcs) > 0
	ranSomething := webRan || portsRan || procsRan
	// A sub-signal that was asked for but could not run (a configured web dir that errored, or /proc
	// unreadable) leaves a gap; with nothing found, that gap means "could not fully check".
	incomplete := webErr || !portsRan || !procsRan

	if found {
		return m.payload(StatusFound, webshells, badPorts, badProcs, listening, len(portRows), len(procRows)), nil
	}
	if !ranSomething {
		return nil, errors.New("no process-anomaly signal could be read (no readable /proc, no readable web-writable directory, or none configured)")
	}
	if incomplete {
		return nil, errors.New("process-anomaly scan was partial (a signal could not be read) and found nothing; no clean bill implied")
	}
	return m.payload(StatusClean, webshells, badPorts, badProcs, listening, len(portRows), len(procRows)), nil
}

func (m ProcessAnomaly) payload(status string, webshells, badPorts, badProcs, listening []string, portsChecked, procCount int) map[string]any {
	return map[string]any{
		"status":          status,
		"webshells":       webshells,
		"webshellCount":   len(webshells),
		"badPorts":        badPorts,
		"badPortCount":    len(badPorts),
		"badProcesses":    badProcs,
		"badProcessCount": len(badProcs),
		"listeningPorts":  listening, // informational context, not flagged
		"portsChecked":    portsChecked,
		"processCount":    procCount,
	}
}

var procNetLine = regexp.MustCompile(`^\s*\d+:\s+[0-9A-Fa-f]+:([0-9A-Fa-f]{4})\s+[0-9A-Fa-f]+:[0-9A-Fa-f]{4}\s+([0-9A-Fa-f]{2})`)

// parseProcNetTCP parses /proc/net/tcp[6]: the local port is the hex after the first ":" in the local address,
// and state 0A = LISTEN. Returns the listening local ports. Pure + testable.
func parseProcNetTCP(content string) []int {
	out := []int{}
	for _, ln := range strings.Split(content, "\n") {
		m := procNetLine.FindStringSubmatch(ln)
		if m == nil {
			continue
		}
		if !strings.EqualFold(m[2], "0A") {
			continue // not LISTEN
		}
		if port, err := strconv.ParseInt(m[1], 16, 32); err == nil {
			out = append(out, int(port))
		}
	}
	return out
}
