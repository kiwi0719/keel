package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"testing"
)

// `agent update` checks the master as the service does: a certificate that is
// not the pinned one passes only with the key the master pushed, and is an
// error otherwise.
func TestAgentUpdateMasterCertificate(t *testing.T) {
	pair, err := selfSignedPair("panel.example.com")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
	check := func(pin []byte, n *node) error {
		return (&masterClient{pin: pin, node: n}).tlsConfig().VerifyConnection(state)
	}
	cert, key, other := sha256.Sum256(leaf.Raw), sha256.Sum256(leaf.RawSubjectPublicKeyInfo), sha256.Sum256([]byte("older certificate"))
	for _, pin := range [][32]byte{cert, key} {
		if err := check(pin[:], &node{}); err != nil {
			t.Errorf("the pinned certificate: %v", err)
		}
	}
	for _, n := range []*node{nil, {}} {
		if check(other[:], n) == nil {
			t.Error("another certificate passed")
		}
	}
	n := &node{}
	n.config.Store(&Config{MasterSPKI: hex.EncodeToString(key[:])})
	if err := check(other[:], n); err != nil {
		t.Errorf("the key the master pushed: %v", err)
	}
	n.config.Store(&Config{MasterSPKI: hex.EncodeToString(other[:])})
	if check(other[:], n) == nil {
		t.Error("a certificate with neither key passed")
	}
}
