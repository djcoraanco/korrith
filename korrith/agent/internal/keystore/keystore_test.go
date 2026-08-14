package keystore

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestKeyFileIs0600: the persisted private key is owner-only (0600). A looser mode would
// expose signing material to other host users.
func TestKeyFileIs0600(t *testing.T) {
	dir := t.TempDir()
	if _, created, err := LoadOrCreate(dir); err != nil || !created {
		t.Fatalf("LoadOrCreate: created=%v err=%v", created, err)
	}
	info, err := os.Stat(filepath.Join(dir, keyFileName))
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key file perm = %o, want 0600", perm)
	}
}

// TestIdempotentNoRegen: re-running LoadOrCreate after a successful create is a no-op --
// created=false and the SAME key bytes are returned (the keypair is never regenerated).
func TestIdempotentNoRegen(t *testing.T) {
	dir := t.TempDir()
	k1, created1, err := LoadOrCreate(dir)
	if err != nil || !created1 {
		t.Fatalf("first LoadOrCreate: created=%v err=%v", created1, err)
	}
	before, err := os.ReadFile(filepath.Join(dir, keyFileName))
	if err != nil {
		t.Fatalf("read key: %v", err)
	}

	k2, created2, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("second LoadOrCreate: %v", err)
	}
	if created2 {
		t.Fatalf("second LoadOrCreate reported created=true (regenerated the key!)")
	}
	after, err := os.ReadFile(filepath.Join(dir, keyFileName))
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("key file changed between calls (regenerated)")
	}
	if !k1.Private().Equal(k2.Private()) {
		t.Fatalf("loaded private key differs from created one")
	}
}

// TestPublicKeyIsSPKIPEM: the exported public key is a PUBLIC KEY PEM block (SPKI), the
// shape enrollAgent expects.
func TestPublicKeyIsSPKIPEM(t *testing.T) {
	dir := t.TempDir()
	k, _, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	pem, err := k.PublicKeySPKIPEM()
	if err != nil {
		t.Fatalf("PublicKeySPKIPEM: %v", err)
	}
	if !bytes.Contains([]byte(pem), []byte("-----BEGIN PUBLIC KEY-----")) {
		t.Fatalf("public key is not an SPKI PEM: %q", pem)
	}
}
