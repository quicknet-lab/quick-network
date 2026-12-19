package keys

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	priv, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	text := EncodePrivate(priv)
	got, err := ParsePrivate(" " + text + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(priv) {
		t.Fatal("private key changed in a round trip")
	}
	pub, err := ParsePublic(EncodePublic(priv.Public().(ed25519.PublicKey)) + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pub, priv[32:]) {
		t.Fatal("public key changed in a round trip")
	}
}

func TestParseRejects(t *testing.T) {
	for _, s := range []string{
		"",
		"not base64!",
		"AAAA",                  // 3 bytes
		strings.Repeat("A", 44), // 33 bytes, no padding
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", // 35 bytes
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=",     // non-canonical padding bits
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",      // missing padding
	} {
		if _, err := ParsePrivate(s); err == nil {
			t.Errorf("ParsePrivate(%q) succeeded", s)
		}
		if _, err := ParsePublic(s); err == nil {
			t.Errorf("ParsePublic(%q) succeeded", s)
		}
	}
}

func TestParseErrorHidesKey(t *testing.T) {
	_, err := ParsePrivate("c2VjcmV0LXNlY3JldA==")
	if err == nil || strings.Contains(err.Error(), "c2VjcmV0") {
		t.Fatalf("error = %v", err)
	}
}

func TestReadPrivateTooLong(t *testing.T) {
	if _, err := ReadPrivate(strings.NewReader(strings.Repeat(" ", maxKeyFile+1))); err == nil {
		t.Fatal("oversize input accepted")
	}
}

func writeKey(t *testing.T, mode os.FileMode) (string, ed25519.PrivateKey) {
	t.Helper()
	priv, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "qnet0.key")
	if err := os.WriteFile(path, []byte(EncodePrivate(priv)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path, priv
}

func TestLoadPrivate(t *testing.T) {
	path, priv := writeKey(t, 0o600)
	got, err := LoadPrivate(path)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(priv) {
		t.Fatal("loaded a different key")
	}
	path, _ = writeKey(t, 0o400)
	if _, err := LoadPrivate(path); err != nil {
		t.Fatalf("mode 0400: %v", err)
	}
}

func TestLoadPrivateRejectsLoosePermissions(t *testing.T) {
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o660, 0o610, 0o601, 0o777} {
		path, _ := writeKey(t, mode)
		_, err := LoadPrivate(path)
		if err == nil || !strings.Contains(err.Error(), "too open") {
			t.Errorf("mode %04o: error = %v", mode, err)
		}
	}
}

func TestLoadPrivateRejectsDirectory(t *testing.T) {
	if _, err := LoadPrivate(t.TempDir()); err == nil {
		t.Fatal("directory accepted as key file")
	}
}

func TestLoadPrivateMissing(t *testing.T) {
	if _, err := LoadPrivate(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Fatal("missing file accepted")
	}
}
