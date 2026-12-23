package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kiwi0719/keel/internal/release"
)

func TestUpdate(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	_, stranger, _ := ed25519.GenerateKey(nil)
	defer func(k string) { releaseKey = k }(releaseKey)
	releaseKey = base64.StdEncoding.EncodeToString(public)

	binary := "keel-node-linux-" + runtime.GOARCH
	commit := time.Date(2026, 12, 23, 4, 0, 0, 0, time.UTC)
	good := func() release.Release {
		sum := sha256.Sum256([]byte("new program"))
		return release.Release{Version: "bbbbbbb", Time: commit.Add(time.Hour), Files: map[string]string{binary: hex.EncodeToString(sum[:])}}
	}
	running := func(version string, pid int, connected bool, inbound bool) NodeStatus {
		return NodeStatus{Version: version, PID: pid, Started: time.Now().Unix(), ConfigRev: 3,
			Master:   &MasterState{URL: "https://m", Connected: connected},
			Inbounds: []InboundStatus{{Type: "anytls", Listen: ":443", Running: inbound}}}
	}
	for _, c := range []struct {
		name    string
		release func(*release.Release)
		key     ed25519.PrivateKey
		served  string            // the binary the master serves
		after   func() NodeStatus // the service's status with the new program
		restart error             // from the first restart
		wantErr string            // "" for success
		wantOld bool              // the old program is what is installed
		none    bool              // nothing to do
	}{
		{name: "installs"},
		{name: "same version", release: func(r *release.Release) { r.Version = "aaaaaaa" }, none: true, wantOld: true},
		{name: "older", release: func(r *release.Release) { r.Time = commit.Add(-time.Hour) }, wantErr: "不比现在的", wantOld: true},
		{name: "same time", release: func(r *release.Release) { r.Time = commit }, wantErr: "不比现在的", wantOld: true},
		{name: "signed by someone else", key: stranger, wantErr: "不可信", wantOld: true},
		{name: "other binary", served: "evil program", wantErr: "校验和", wantOld: true},
		{name: "no binary for this CPU", release: func(r *release.Release) { r.Files = nil }, wantErr: "没有 " + binary, wantOld: true},
		{name: "other version inside", release: func(r *release.Release) { r.Version = "ccccccc" }, wantErr: "清单上是", wantOld: true},
		{name: "does not start", restart: errors.New("exit 1"), wantErr: "已换回 aaaaaaa", wantOld: true},
		{name: "loses the master", after: func() NodeStatus { return running("bbbbbbb", 2, false, true) }, wantErr: "连不上主控", wantOld: true},
		{name: "loses an inbound", after: func() NodeStatus { return running("bbbbbbb", 2, true, false) }, wantErr: "入站 anytls :443", wantOld: true},
		{name: "still the old process", after: func() NodeStatus { return running("bbbbbbb", 1, true, true) }, wantErr: "没有启动", wantOld: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			self, statusPath := filepath.Join(dir, "keel-node"), filepath.Join(dir, "status.json")
			writeStatus := func(s NodeStatus) {
				content, _ := json.Marshal(s)
				os.WriteFile(statusPath, content, 0o600)
			}
			os.WriteFile(self, []byte("old program"), 0o755)
			writeStatus(running("aaaaaaa", 1, true, true))
			r, key, served := good(), private, "new program"
			if c.release != nil {
				c.release(&r)
			}
			if c.key != nil {
				key = c.key
			}
			if c.served != "" {
				served = c.served
			}
			signed, err := release.Sign(r, key)
			if err != nil {
				t.Fatal(err)
			}
			restarts := 0
			u := &updater{
				self: self, version: "aaaaaaa", built: commit.Format(time.RFC3339), statusPath: statusPath,
				fetch: func(name string, w io.Writer) error {
					content := []byte(served)
					if name == release.FileName {
						content = signed
					}
					_, err := w.Write(content)
					return err
				},
				versionOf: func(string) (string, error) { return "bbbbbbb", nil },
				restart: func() error {
					restarts++
					if restarts > 1 {
						return nil // back to the old program
					}
					if c.restart != nil {
						return c.restart
					}
					if c.after != nil {
						writeStatus(c.after())
					} else {
						writeStatus(running("bbbbbbb", 2, true, true))
					}
					return nil
				},
				start: 50 * time.Millisecond, timeout: 100 * time.Millisecond, poll: 5 * time.Millisecond,
			}
			got, err := u.run()
			if c.wantErr == "" && err != nil || c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
				t.Fatalf("error %v, want %q", err, c.wantErr)
			}
			if (got == "bbbbbbb") != (c.wantErr == "" && !c.none) {
				t.Errorf("installed %q", got)
			}
			want := "new program"
			if c.wantOld {
				want = "old program"
			}
			if content, _ := os.ReadFile(self); string(content) != want {
				t.Errorf("%s is installed, want %s", content, want)
			}
			if _, err := os.Stat(self + ".new"); err == nil {
				t.Error("the download was left behind")
			}
		})
	}
}

// The outcome of an update is reported once, and again after a reconnect.
func TestUpdateStateReported(t *testing.T) {
	dir := t.TempDir()
	m := &masterClient{node: &node{users: newRegistry(filepath.Join(dir, "usage.json")), prober: newProber(), destProber: newProber()}, updates: &updateLink{stateDir: dir}}
	if u := m.report().Update; u == nil || u.Version != "" {
		t.Fatalf("first report: %+v", u)
	}
	if u := m.report().Update; u != nil {
		t.Fatalf("unchanged, yet reported: %+v", u)
	}
	os.WriteFile(filepath.Join(dir, updateOutcome), []byte(`{"version":"bbbbbbb","error":"x","at":5}`), 0o600)
	if u := m.report().Update; u == nil || u.Version != "bbbbbbb" || u.Error != "x" {
		t.Fatalf("after an update: %+v", u)
	}
	m.updateSent = nil // as session does
	if u := m.report().Update; u == nil || u.Error != "x" {
		t.Fatalf("after a reconnect: %+v", u)
	}
}
