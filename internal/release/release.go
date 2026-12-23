// Package release is the signed list of node binaries a master hands out.
//
// The master only stores and serves it: nodes check the signature against the
// key compiled into them, so whoever takes over a master still cannot run a
// program of their own on the nodes. The private key stays off the servers
// (see cmd/keel-release).
package release

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

// FileName is the list's name in the master's dist directory.
const FileName = "keel-node-release.json"

// context keeps the signature from meaning anything elsewhere.
const context = "keel-node release v1\x00"

// Release names one version of the node and its binaries.
type Release struct {
	Version string `json:"version"`
	// Time is the commit time of the source. A node only moves to a later
	// one, so an old signed release cannot be used to bring old bugs back.
	Time time.Time `json:"time"`
	// Files maps a binary's name (keel-node-linux-amd64) to its hex SHA-256.
	Files map[string]string `json:"files"`
}

type envelope struct {
	Payload   []byte `json:"payload"` // the Release as JSON
	Signature []byte `json:"signature"`
}

// Sign returns the content of FileName for r.
func Sign(r Release, key ed25519.PrivateKey) ([]byte, error) {
	payload, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return json.Marshal(envelope{payload, ed25519.Sign(key, append([]byte(context), payload...))})
}

// Verify reads the content of FileName, signed with the private half of
// publicKey (base64).
func Verify(content []byte, publicKey string) (*Release, error) {
	key, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("no valid release key in this build")
	}
	var e envelope
	if err := json.Unmarshal(content, &e); err != nil {
		return nil, err
	}
	if !ed25519.Verify(key, append([]byte(context), e.Payload...), e.Signature) {
		return nil, errors.New("bad signature")
	}
	var r Release
	if err := json.Unmarshal(e.Payload, &r); err != nil {
		return nil, err
	}
	if r.Version == "" || r.Time.IsZero() {
		return nil, errors.New("no version or time")
	}
	return &r, nil
}
