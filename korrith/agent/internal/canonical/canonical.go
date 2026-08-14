// Package canonical produces the deterministic byte string the agent signs and the Korrith
// server verifies. It is a byte-for-byte port of the server's stableStringify
// (src/lib/agents/host-agent.ts): a sorted-key JSON serialization.
//
// Why NOT encoding/json: Go's encoder (a) HTML-escapes '<', '>' and '&' as < etc by
// default, which JS JSON.stringify does NOT, and (b) does not guarantee JS's key ordering.
// Either divergence would make a signature the server computed over its own canonical bytes
// fail to match ours. So this re-implements JS JSON.stringify string escaping and JS object
// key ordering exactly. The cross-language contract is locked by a shared fixture that both
// the Go test (canonical_test.go) and the server-side gate test
// (test/host-agent-go-contract.test.mts) verify against.
package canonical

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Marshal returns the canonical serialization of v, matching the server's stableStringify.
//
// It returns an ERROR (never panics) for anything reachable from a collector payload that
// cannot be canonicalized safely, so a bad payload flows through collect.Collect to
// status=unavailable rather than crashing a long-running daemon into a restart loop:
//   - an unsupported value type (a float, a struct, etc.). Supported types are EXACTLY what
//     an evidence payload uses: nil, bool, string, int/int64, []any, []string, map[string]any.
//     JS number formatting for non-integers differs from Go's, so a float must be converted
//     to an integer (or string) before signing -- we refuse it rather than emit divergent bytes.
//   - a NON-ASCII map key (see the ordering note on the map case below).
func Marshal(v any) (string, error) {
	var b strings.Builder
	if err := write(&b, v); err != nil {
		return "", err
	}
	return b.String(), nil
}

func write(b *strings.Builder, v any) error {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		writeString(b, t)
	case int:
		b.WriteString(strconv.FormatInt(int64(t), 10))
	case int64:
		b.WriteString(strconv.FormatInt(t, 10))
	case []any:
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case []string:
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			writeString(b, e)
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		// KEY ORDERING. JS Object.keys().sort() orders by UTF-16 code unit; Go's sort.Strings
		// orders by UTF-8 byte. These are NOT equivalent in general: they diverge for code
		// points >= U+10000, whose surrogate pairs sort BELOW U+E000-U+FFFF in UTF-16 but ABOVE
		// them in UTF-8. Within ASCII (< U+0080) the two orderings coincide exactly. Evidence
		// payload keys are code-controlled field names and are always ASCII, so rather than
		// carry a UTF-16 comparator (more code, more room for a subtle bug) we ENFORCE
		// ASCII-only keys and fail loudly and locally on a violation -- a non-ASCII key is a
		// real bug in a collector, diagnosable here, not a silent signature mismatch later.
		for _, k := range keys {
			if !isASCII(k) {
				return fmt.Errorf("canonical: non-ASCII map key %q -- evidence payload keys must be ASCII (Go byte order matches JS UTF-16 order only within ASCII; a non-ASCII key would sign different bytes than the server)", k)
			}
		}
		sort.Strings(keys) // safe: all keys verified ASCII, so byte order == JS UTF-16 order
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeString(b, k)
			b.WriteByte(':')
			if err := write(b, t[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("canonical: unsupported value type %T (payloads must be nil/bool/string/int/int64/[]any/[]string/map[string]any; convert a float to an int or string before signing)", v)
	}
	return nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// writeString mirrors JS JSON.stringify string escaping exactly: it escapes '"' and '\\',
// the named control escapes (\b \t \n \f \r), and any other control char (<0x20) as \u00xx
// (lowercase). Everything else -- including '/', '<', '>', '&' and all non-ASCII -- is
// emitted as literal UTF-8, exactly as JSON.stringify does (which, unlike Go's encoder,
// does NOT HTML-escape those). Ranging a Go string decodes UTF-8 to runes; WriteRune
// re-encodes, round-tripping valid UTF-8 unchanged. Note ASCII keys are enforced above, but
// string VALUES may be any valid UTF-8 (a value's bytes are escaped, never sorted).
func writeString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}
