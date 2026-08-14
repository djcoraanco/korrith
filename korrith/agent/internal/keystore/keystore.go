// Package keystore manages the agent's on-host Ed25519 identity. The private key is
// generated ON the host, persisted 0600, and NEVER leaves the host or appears in a log.
// The public key is exported as SPKI PEM, exactly what the server's enrollAgent /
// isValidAgentPublicKey expects.
package keystore

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// The private key filename inside the state dir. 0600, owner-only.
const keyFileName = "agent_ed25519_key.pem"

type Keys struct {
	priv ed25519.PrivateKey
}

// Private returns the signing key. Callers MUST NOT log it.
func (k Keys) Private() ed25519.PrivateKey { return k.priv }

// PublicKeySPKIPEM returns the SPKI PEM to register at enrollment (matches Node's
// spki/pem export and the server's isValidAgentPublicKey check).
func (k Keys) PublicKeySPKIPEM() (string, error) {
	pub, ok := k.priv.Public().(ed25519.PublicKey)
	if !ok {
		return "", fmt.Errorf("keystore: unexpected public key type")
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("keystore: marshal spki: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// LoadOrCreate returns the on-host keypair, generating it ONCE (persisted 0600) if absent.
// It is idempotent: a second call after a successful create LOADS the same key and never
// regenerates it. The bool reports whether this call created a new key.
func LoadOrCreate(stateDir string) (Keys, bool, error) {
	path := filepath.Join(stateDir, keyFileName)

	if b, err := os.ReadFile(path); err == nil {
		k, perr := parsePrivatePEM(b)
		if perr != nil {
			return Keys{}, false, fmt.Errorf("keystore: existing key at %s is unreadable (refusing to overwrite): %w", path, perr)
		}
		return k, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return Keys{}, false, fmt.Errorf("keystore: stat key: %w", err)
	}

	// Absent: generate and persist, owner-only.
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return Keys{}, false, fmt.Errorf("keystore: create state dir: %w", err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Keys{}, false, fmt.Errorf("keystore: generate key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return Keys{}, false, fmt.Errorf("keystore: marshal pkcs8: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	// O_EXCL so a concurrent creator cannot be clobbered; explicit 0600 mode. Chmod after
	// to force 0600 regardless of umask, so the on-disk perms are deterministic.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		// A racing creator won: load what is there rather than fail.
		if errors.Is(err, os.ErrExist) {
			b, rerr := os.ReadFile(path)
			if rerr != nil {
				return Keys{}, false, fmt.Errorf("keystore: key appeared but unreadable: %w", rerr)
			}
			k, perr := parsePrivatePEM(b)
			if perr != nil {
				return Keys{}, false, perr
			}
			return k, false, nil
		}
		return Keys{}, false, fmt.Errorf("keystore: open key for write: %w", err)
	}
	if _, err := f.Write(pemBytes); err != nil {
		f.Close()
		return Keys{}, false, fmt.Errorf("keystore: write key: %w", err)
	}
	if err := f.Close(); err != nil {
		return Keys{}, false, fmt.Errorf("keystore: close key: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return Keys{}, false, fmt.Errorf("keystore: chmod key: %w", err)
	}
	return Keys{priv: priv}, true, nil
}

func parsePrivatePEM(b []byte) (Keys, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return Keys{}, fmt.Errorf("keystore: no PEM block")
	}
	key, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return Keys{}, fmt.Errorf("keystore: parse pkcs8: %w", err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return Keys{}, fmt.Errorf("keystore: not an Ed25519 private key")
	}
	return Keys{priv: priv}, nil
}
