package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/G360Pmk/Korrith/agent/internal/canonical"
	"github.com/G360Pmk/Korrith/agent/internal/collect"
	"github.com/G360Pmk/Korrith/agent/internal/keystore"
)

// mockServer mirrors the REAL server's verification path in Go: it registers the enrolled
// public key, then for each evidence post reconstructs the core exactly as
// src/lib/agents/host-agent.ts does and verifies the Ed25519 signature over the canonical
// bytes. If the agent's signing diverges from the canonical contract, VerifiedOK stays
// false and the test fails.
type mockServer struct {
	mu           sync.Mutex
	enrollCount  int
	evidenceHits int
	verifiedOK   int
	pubKey       ed25519.PublicKey
	agentID      string
	credential   string
	clientID     string
	host         string
	caps         []string
}

func newMock() *mockServer {
	return &mockServer{
		agentID:    "agent_test_1",
		credential: "kagc_testcredential",
		clientID:   "client_demo",
		host:       "web-01",
		caps:       []string{"os-patch"},
	}
}

func (m *mockServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/agents/enroll", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.enrollCount++
		var body struct {
			Token     string `json:"token"`
			PublicKey string `json:"publicKey"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		blk, _ := pem.Decode([]byte(body.PublicKey))
		if blk == nil {
			http.Error(w, `{"ok":false,"reason":"bad key"}`, http.StatusUnauthorized)
			return
		}
		pk, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			http.Error(w, `{"ok":false,"reason":"bad key"}`, http.StatusUnauthorized)
			return
		}
		m.pubKey = pk.(ed25519.PublicKey)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "agentId": m.agentID, "credential": m.credential,
			"clientId": m.clientID, "host": m.host, "capabilities": m.caps,
		})
	})
	mux.HandleFunc("/api/agents/evidence", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.evidenceHits++
		if r.Header.Get("x-agent-credential") != m.credential {
			http.Error(w, `{"ok":false,"reason":"agent credential rejected"}`, http.StatusUnauthorized)
			return
		}
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		// Reconstruct the core the way the server does (clientId may be null).
		core := map[string]any{
			"capability": b["capability"],
			"clientId":   b["clientId"],
			"host":       b["host"],
			"nonce":      b["nonce"],
			"issuedAt":   b["issuedAt"],
			"payload":    b["payload"],
		}
		canon, cerr := canonical.Marshal(normalizeJSON(core))
		if cerr != nil {
			http.Error(w, `{"ok":false,"reason":"canonical"}`, http.StatusBadRequest)
			return
		}
		sig, _ := base64.StdEncoding.DecodeString(b["signature"].(string))
		if m.pubKey != nil && ed25519.Verify(m.pubKey, []byte(canon), sig) {
			m.verifiedOK++
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "evidenceId": "ev_1"})
			return
		}
		http.Error(w, `{"ok":false,"reason":"signature does not verify"}`, http.StatusUnauthorized)
	})
	return mux
}

// normalizeJSON converts encoding/json's decoded shapes (float64 numbers) into the integer
// types canonical.Marshal supports, matching how the server (JS) treats whole numbers. The
// agent only ever sends integer counts, so any whole float64 becomes int64.
func normalizeJSON(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = normalizeJSON(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = normalizeJSON(val)
		}
		return out
	case float64:
		return int64(t)
	default:
		return v
	}
}

func TestEnrollOnceThenIdempotent(t *testing.T) {
	m := newMock()
	srv := httptest.NewServer(m.handler())
	defer srv.Close()

	dir := t.TempDir()
	keys, _, err := keystore.LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("keys: %v", err)
	}
	pub, err := keys.PublicKeySPKIPEM()
	if err != nil {
		t.Fatalf("pub: %v", err)
	}
	ctx := context.Background()

	enr1, did1, err := EnsureEnrolled(ctx, srv.Client(), srv.URL, "kagt_token", dir, pub)
	if err != nil || !did1 {
		t.Fatalf("first EnsureEnrolled: did=%v err=%v", did1, err)
	}

	// Second call: state exists -> no enroll, no network hit, same agent.
	keyBefore, _, _ := keystore.LoadOrCreate(dir)
	enr2, did2, err := EnsureEnrolled(ctx, srv.Client(), srv.URL, "kagt_token", dir, pub)
	if err != nil {
		t.Fatalf("second EnsureEnrolled: %v", err)
	}
	if did2 {
		t.Fatalf("second EnsureEnrolled re-enrolled (should be a no-op)")
	}
	if m.enrollCount != 1 {
		t.Fatalf("enroll endpoint hit %d times, want exactly 1", m.enrollCount)
	}
	if enr1.AgentID != enr2.AgentID {
		t.Fatalf("agentId changed across calls: %s vs %s", enr1.AgentID, enr2.AgentID)
	}
	keyAfter, _, _ := keystore.LoadOrCreate(dir)
	if !keyBefore.Private().Equal(keyAfter.Private()) {
		t.Fatalf("keypair regenerated across enrollment calls")
	}
}

func TestRunOnceSignatureVerifies(t *testing.T) {
	m := newMock()
	srv := httptest.NewServer(m.handler())
	defer srv.Close()

	dir := t.TempDir()
	keys, _, err := keystore.LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("keys: %v", err)
	}
	pub, _ := keys.PublicKeySPKIPEM()
	ctx := context.Background()

	enr, _, err := EnsureEnrolled(ctx, srv.Client(), srv.URL, "kagt_token", dir, pub)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}

	if err := RunOnce(ctx, srv.Client(), srv.URL, enr, keys.Private(), []collect.Reader{collect.OSPatch{}}); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if m.evidenceHits != 1 {
		t.Fatalf("evidence endpoint hit %d times, want 1", m.evidenceHits)
	}
	if m.verifiedOK != 1 {
		t.Fatalf("server verified %d signatures, want 1 -- the agent's signature did not verify against the reconstructed canonical core", m.verifiedOK)
	}
}
