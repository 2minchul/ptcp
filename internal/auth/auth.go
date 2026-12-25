// Package auth derives every credential ptcp uses from one shared key.
//
// The two endpoints hold the master key. The relay holds only RelayKey, which
// lets it authenticate connections but not decrypt or impersonate an endpoint.
package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

const KeySize = 32

func NewKey() []byte {
	k := make([]byte, KeySize)
	rand.Read(k) // never fails: crypto/rand aborts the program instead
	return k
}

func EncodeKey(k []byte) string { return base64.RawURLEncoding.EncodeToString(k) }

func DecodeKey(s string) ([]byte, error) {
	k, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(k) != KeySize {
		return nil, errors.New("invalid key: want 43 base64url characters")
	}
	return k, nil
}

func derive(master []byte, info string) []byte {
	k, err := hkdf.Key(sha256.New, master, nil, info, KeySize)
	if err != nil {
		panic(err) // only possible for absurd output lengths
	}
	return k
}

func RelayKey(master []byte) []byte { return derive(master, "ptcp relay v1") }

// TLSConfig returns a TLS 1.3 config usable on both sides. Each side presents,
// and requires from the peer, the ed25519 identity derived from the master key.
func TLSConfig(master []byte) (*tls.Config, error) {
	priv := ed25519.NewKeyFromSeed(derive(master, "ptcp tls identity v1"))
	pub := priv.Public().(ed25519.PublicKey)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ptcp"},
		// Validity is not checked: trust comes from the pinned key, and the
		// two machines' clocks are known to disagree.
		NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:  time.Date(2120, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("create certificate: %w", err)
	}
	return &tls.Config{
		MinVersion:                  tls.VersionTLS13,
		Certificates:                []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		ClientAuth:                  tls.RequireAnyClientCert,
		InsecureSkipVerify:          true, // replaced by the pin below
		SessionTicketsDisabled:      true,
		DynamicRecordSizingDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("peer sent no certificate")
			}
			got, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
			if !ok || !bytes.Equal(got, pub) {
				return errors.New("peer key mismatch: the two machines use different keys")
			}
			return nil
		},
	}, nil
}
