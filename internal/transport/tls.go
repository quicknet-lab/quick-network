package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"time"
)

// TLS: each side presents a self-signed certificate made from
// its node key; the certificate only carries the key. Chains, names and dates
// are not checked: the pinned key is the trust.

var (
	errBadCertificate = errors.New("transport: peer certificate is not one ed25519 key")
	errUnknownKey     = errors.New("transport: peer key is not configured")
	errWrongKey       = errors.New("transport: server key is not the dialed peer's")
)

func certificate(priv ed25519.PrivateKey) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

// certKey parses the single certificate a peer presented and returns its key.
func certKey(raw [][]byte) (Key, error) {
	if len(raw) != 1 {
		return Key{}, errBadCertificate
	}
	c, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return Key{}, errBadCertificate
	}
	pub, ok := c.PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return Key{}, errBadCertificate
	}
	return Key(pub), nil
}

func (t *Transport) baseTLS() *tls.Config {
	return &tls.Config{
		Certificates:           []tls.Certificate{t.cert},
		MinVersion:             tls.VersionTLS13,
		NextProtos:             []string{alpn},
		SessionTicketsDisabled: true, // no resumption, no 0-RTT: every connection checks the key
	}
}

// serverTLS admits only configured keys; an unknown key fails the handshake.
func (t *Transport) serverTLS() *tls.Config {
	c := t.baseTLS()
	c.ClientAuth = tls.RequireAnyClientCert
	c.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		k, err := certKey(raw)
		if err != nil {
			return err
		}
		if _, ok := t.peers[k]; !ok {
			return errUnknownKey
		}
		return nil
	}
	return c
}

// clientTLS admits exactly the dialed peer's key. The server name stays
// empty: quic-go fills in the IP address, which crypto/tls never sends as
// SNI, so the handshake carries no name.
func (t *Transport) clientTLS(peer Key) *tls.Config {
	c := t.baseTLS()
	c.InsecureSkipVerify = true // chains and names are not used; VerifyPeerCertificate checks the key
	c.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		k, err := certKey(raw)
		if err != nil {
			return err
		}
		if k != peer {
			return errWrongKey
		}
		return nil
	}
	return c
}
