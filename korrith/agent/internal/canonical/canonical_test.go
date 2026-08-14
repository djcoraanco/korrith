package canonical

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// fixture mirrors agent/testdata/contract_fixture.json -- the ONE source of truth shared
// with the server-side gate test. This locks the Go signer to those exact bytes.
type fixture struct {
	SeedHex      string `json:"seedHex"`
	PublicKeyPem string `json:"publicKeyPem"`
	Core         struct {
		Capability string `json:"capability"`
		ClientID   string `json:"clientId"`
		Host       string `json:"host"`
		Nonce      string `json:"nonce"`
		IssuedAt   string `json:"issuedAt"`
		Payload    struct {
			Status          string   `json:"status"`
			Updates         []string `json:"updates"`
			UpdateCount     int      `json:"updateCount"`
			TotalOsPackages int      `json:"totalOsPackages"`
		} `json:"payload"`
	} `json:"core"`
	Canonical string `json:"canonical"`
	Signature string `json:"signature"`
}

func loadFixture(t *testing.T) fixture {
	t.Helper()
	// Resolve testdata/ relative to the module root (two dirs up from this package).
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "contract_fixture.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var f fixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	return f
}

// The core as the agent builds it for the poster (see internal/protocol).
func coreFromFixture(f fixture) map[string]any {
	return map[string]any{
		"capability": f.Core.Capability,
		"clientId":   f.Core.ClientID,
		"host":       f.Core.Host,
		"nonce":      f.Core.Nonce,
		"issuedAt":   f.Core.IssuedAt,
		"payload": map[string]any{
			"status":          f.Core.Payload.Status,
			"updates":         f.Core.Payload.Updates,
			"updateCount":     f.Core.Payload.UpdateCount,
			"totalOsPackages": f.Core.Payload.TotalOsPackages,
		},
	}
}

// TestCanonicalMatchesServerFixture: the Go canonical bytes are byte-identical to the
// server's stableStringify output captured in the fixture. Red here means the agent and
// server no longer agree on WHAT is signed.
func TestCanonicalMatchesServerFixture(t *testing.T) {
	f := loadFixture(t)
	got, err := Marshal(coreFromFixture(f))
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if got != f.Canonical {
		t.Fatalf("canonical mismatch:\n got=%s\nwant=%s", got, f.Canonical)
	}
}

// TestSignatureRoundTrip: reproducing the key from the fixture seed and signing the
// canonical bytes yields the fixture signature byte-for-byte (Ed25519 is deterministic),
// AND the derived SPKI public key PEM matches the fixture. With the server-side gate test
// verifying the SAME signature, this proves the Go->server round trip.
func TestSignatureRoundTrip(t *testing.T) {
	f := loadFixture(t)
	seed, err := hexDecode(f.SeedHex)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	priv := ed25519.NewKeyFromSeed(seed)

	canon, err := Marshal(coreFromFixture(f))
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(canon)))
	if sig != f.Signature {
		t.Fatalf("signature mismatch:\n got=%s\nwant=%s", sig, f.Signature)
	}

	pub := priv.Public().(ed25519.PublicKey)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal spki: %v", err)
	}
	gotPem := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if trimNL(gotPem) != trimNL(f.PublicKeyPem) {
		t.Fatalf("public key PEM mismatch:\n got=%s\nwant=%s", gotPem, f.PublicKeyPem)
	}
}

// TestStringEscapingMatchesJS locks the JS JSON.stringify escaping contract: named control
// escapes and '\\'/'"', but '/', '<', '>', '&' stay LITERAL (Go's encoding/json would
// \u-escape the last three). A regression silently breaks signatures on such payloads.
func TestStringEscapingMatchesJS(t *testing.T) {
	type tc struct{ in, want string }
	cases := []tc{
		{"a/b", `"a/b"`},
		{"x<y>z&w", `"x<y>z&w"`},
		{"tab\tend", `"tab\tend"`},
		{"nl\nend", `"nl\nend"`},
		{"q\"q", `"q\"q"`},
		{"back\\slash", `"back\\slash"`},
		// A control char (0x01) ->  (lowercase). Input and expectation are built from
		// bytes so no invisible literal lives in source (the Stage-1 bug: the expectation held
		// a raw 0x01 that rendered as nothing, so "want" was silently "ctlend").
		{string([]byte{'c', 't', 'l', 0x01, 'e', 'n', 'd'}), string([]byte{'"', 'c', 't', 'l', '\\', 'u', '0', '0', '0', '1', 'e', 'n', 'd', '"'})},
	}
	for _, c := range cases {
		got, err := Marshal(c.in)
		if err != nil {
			t.Errorf("Marshal(%q) error: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("Marshal(%q) = %s, want %s", c.in, got, c.want)
		}
	}
}

// TestUnsupportedTypeErrors: a float (or other unsupported type) must return an ERROR, not
// panic -- so a bad value reachable from a payload flows to status=unavailable through
// collect.Collect instead of crashing the daemon into a restart loop.
func TestUnsupportedTypeErrors(t *testing.T) {
	if _, err := Marshal(map[string]any{"n": 1.5}); err == nil {
		t.Fatalf("expected an error on a float value, got nil")
	}
	// Nested under a payload-shaped map, too (the realistic path).
	if _, err := Marshal(map[string]any{"payload": map[string]any{"ratio": 0.5}}); err == nil {
		t.Fatalf("expected an error on a nested float value, got nil")
	}
}

// TestNonASCIIKeyErrors: a non-ASCII map key must return an ERROR (not panic, not silently
// mis-order), because Go byte order only matches JS UTF-16 order within ASCII. Proves the
// Defect-A choice: enforce ASCII keys, fail loud and local.
func TestNonASCIIKeyErrors(t *testing.T) {
	if _, err := Marshal(map[string]any{"café": 1}); err == nil { // "café"
		t.Fatalf("expected an error on a non-ASCII map key, got nil")
	}
	// A surrogate-pair-range key (>= U+10000) -- the exact case where sort.Strings would
	// have diverged from JS -- must also error, not silently sign different bytes.
	if _, err := Marshal(map[string]any{"a\U0001F600b": 1}); err == nil { // contains an emoji
		t.Fatalf("expected an error on a supplementary-plane map key, got nil")
	}
	// A non-ASCII string VALUE is fine (only KEYS are constrained; values are escaped, not sorted).
	if _, err := Marshal(map[string]any{"note": "café"}); err != nil {
		t.Fatalf("a non-ASCII string value should be allowed, got error: %v", err)
	}
}

// --- tiny stdlib-only helpers (no deps) ---

func hexDecode(s string) ([]byte, error) {
	if len(s)%2 != 0 {
		return nil, fmt.Errorf("odd hex length")
	}
	out := make([]byte, len(s)/2)
	for i := 0; i < len(out); i++ {
		hi, err := hexNib(s[i*2])
		if err != nil {
			return nil, err
		}
		lo, err := hexNib(s[i*2+1])
		if err != nil {
			return nil, err
		}
		out[i] = hi<<4 | lo
	}
	return out, nil
}

func hexNib(c byte) (byte, error) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', nil
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, nil
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, nil
	}
	return 0, fmt.Errorf("bad hex nibble %q", c)
}

func trimNL(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}
