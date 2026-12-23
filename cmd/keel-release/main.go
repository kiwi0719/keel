// keel-release signs the node binaries a master hands out, so nodes can
// update themselves from it (see internal/release).
//
//	keel-release keygen -key FILE      make a key; prints the public half
//	keel-release sign -key FILE DIR    write DIR/keel-node-release.json for the
//	                                   keel-node-linux-* binaries in DIR
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kiwi0719/keel/internal/release"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "keel-release:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	usage := errors.New("usage: keel-release keygen -key FILE | keel-release sign -key FILE DIR")
	if len(args) == 0 {
		return usage
	}
	fs := flag.NewFlagSet("keel-release", flag.ContinueOnError)
	keyPath := fs.String("key", "", "private key file")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *keyPath == "" {
		return usage
	}
	switch args[0] {
	case "keygen":
		return keygen(*keyPath)
	case "sign":
		if fs.NArg() != 1 {
			return usage
		}
		return sign(*keyPath, fs.Arg(0))
	}
	return usage
}

func keygen(path string) error {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	// O_EXCL: every node trusts the old key; never write over it.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintln(f, base64.StdEncoding.EncodeToString(key.Seed())); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	fmt.Println(publicKey(key))
	return nil
}

func publicKey(key ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
}

func sign(keyPath, dir string) error {
	content, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(content)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("not a key made by keygen: " + keyPath)
	}
	key := ed25519.NewKeyFromSeed(seed)
	names, _ := filepath.Glob(filepath.Join(dir, "keel-node-linux-*"))
	if len(names) == 0 {
		return errors.New("no keel-node-linux-* in " + dir)
	}
	r := release.Release{Files: map[string]string{}}
	for _, name := range names {
		version, built, err := source(name)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if r.Version != "" && (r.Version != version || !r.Time.Equal(built)) {
			return fmt.Errorf("%s is from commit %s, the others from %s", name, version, r.Version)
		}
		r.Version, r.Time = version, built
		binary, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(binary)
		r.Files[filepath.Base(name)] = hex.EncodeToString(sum[:])
	}
	signed, err := release.Sign(r, key)
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, release.FileName), signed, 0o644); err != nil {
		return err
	}
	fmt.Printf("%s %s, %d binaries, key %s\n", r.Version, r.Time.Format(time.RFC3339), len(names), publicKey(key))
	return nil
}

// source is the commit a binary was built from, as keel-node -version has it.
func source(path string) (version string, built time.Time, err error) {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return "", built, err
	}
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			if len(s.Value) >= 7 {
				version = s.Value[:7]
			}
		case "vcs.time":
			built, err = time.Parse(time.RFC3339, s.Value)
			if err != nil {
				return "", built, err
			}
		case "vcs.modified":
			if s.Value != "false" {
				return "", built, errors.New("built from uncommitted changes")
			}
		}
	}
	if version == "" || built.IsZero() {
		return "", built, errors.New("built without commit information")
	}
	return version, built, nil
}
