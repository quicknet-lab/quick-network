// Package keys generates, encodes and loads ed25519 node keys.
//
// A private key is written as the standard base64 of its 32-byte seed on one
// line; a public key as the standard base64 of its 32 bytes.
package keys

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// maxKeyFile bounds what is read from a key file or stdin.
const maxKeyFile = 1024

// Generate returns a new random private key.
func Generate() (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

// EncodePrivate returns the text form of a private key.
func EncodePrivate(priv ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(priv.Seed())
}

// EncodePublic returns the text form of a public key.
func EncodePublic(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// ParsePrivate parses the text form of a private key. Surrounding white space
// is ignored.
func ParsePrivate(s string) (ed25519.PrivateKey, error) {
	seed, err := decode32(s)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// ParsePublic parses the text form of a public key. Surrounding white space
// is ignored.
func ParsePublic(s string) (ed25519.PublicKey, error) {
	b, err := decode32(s)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	return ed25519.PublicKey(b), nil
}

func decode32(s string) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, errors.New("not valid base64")
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("%d bytes, want 32", len(b))
	}
	return b, nil
}

// ReadPrivate reads the text form of a private key from r.
func ReadPrivate(r io.Reader) (ed25519.PrivateKey, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxKeyFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxKeyFile {
		return nil, errors.New("private key: input too long")
	}
	return ParsePrivate(string(b))
}

// LoadPrivate reads a private key file. The file must be owned by the user
// running qnet (root, for the daemon) and not accessible by group or others.
func LoadPrivate(path string) (ed25519.PrivateKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := CheckPrivateFile(f); err != nil {
		return nil, err
	}
	priv, err := ReadPrivate(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return priv, nil
}

// CheckPrivateFile checks an open file that holds secrets or trusted
// configuration: a regular file, owned by the effective user, with no
// permission bits for group or others. The check is made on the open file,
// so it applies to exactly what is read.
func CheckPrivateFile(f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file", f.Name())
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%s: permissions %04o are too open; run: chmod 600 %s", f.Name(), perm, f.Name())
	}
	return checkOwner(f.Name(), info)
}
