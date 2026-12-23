package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/kiwi0719/keel/internal/release"
)

// Updating the node program. The service itself cannot write to
// /usr/local/bin (its systemd sandbox is read-only), so when the master says
// there is a new version it only leaves updateRequest in its state directory.
// That starts keel-node-update.service, which runs `agent auto-update` as
// root: it takes nothing from the request but the wish, fetches the signed
// release from the master, installs it and puts the old program back if the
// new one does not come up.

// releaseKey is the public half of the key releases are signed with. Build
// with -ldflags "-X main.releaseKey=..." to use your own (keel-release keygen).
var releaseKey = "gLYTvN99ikEVZV7S9RaFsOEkCFoYG9RX++Yy/l0HHVI="

const (
	updateRequest = "update-request"
	updateOutcome = "update-result.json"
	updateLock    = "update.lock"
	updateUnit    = "/etc/systemd/system/keel-node-update"
	maxBinary     = 128 << 20
)

// updateResult is how the last update ended.
type updateResult struct {
	Version string `json:"version"`
	Error   string `json:"error,omitempty"`
	At      int64  `json:"at"`
}

// UpdateState is what a report says about updating: sent first on every
// connection and then when it changes.
type UpdateState struct {
	// Ready: this node can update itself when asked.
	Ready   bool   `json:"ready"`
	Version string `json:"version,omitempty"`
	Error   string `json:"error,omitempty"`
	At      int64  `json:"at,omitempty"`
}

// updateLink is the running service's side of updates.
type updateLink struct {
	stateDir, configPath string
}

func (l *updateLink) state() UpdateState {
	var s UpdateState
	if l == nil {
		return s
	}
	s.Ready = l.ready()
	var r updateResult
	if content, err := os.ReadFile(filepath.Join(l.stateDir, updateOutcome)); err == nil && json.Unmarshal(content, &r) == nil {
		s.Version, s.Error, s.At = r.Version, r.Error, r.At
	}
	return s
}

func (l *updateLink) ready() bool {
	switch detectInit() {
	case "systemd":
		// Installed by `agent enable-update`, for this state directory.
		unit, err := os.ReadFile(updateUnit + ".path")
		return err == nil && bytes.Contains(unit, []byte("="+filepath.Join(l.stateDir, updateRequest)+"\n"))
	case "openrc":
		return os.Geteuid() == 0
	}
	return false
}

// request asks for an update to version (only used to name the outcome).
func (l *updateLink) request(version string) error {
	if l == nil || !l.ready() {
		return errors.New("updates are not set up here; run `agent enable-update`")
	}
	if err := writeFileAtomic(filepath.Join(l.stateDir, updateRequest), []byte(version), 0o600); err != nil {
		return err
	}
	if detectInit() != "openrc" {
		return nil // the path unit sees the file
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	// In a session of its own, so restarting the service leaves it alone.
	cmd := exec.Command(self, "agent", "-c", l.configPath, "-state-dir", l.stateDir, "auto-update")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err = cmd.Start(); err == nil {
		go cmd.Wait()
	}
	return err
}

// updater installs the master's release in place of the program at self.
type updater struct {
	self           string
	version, built string // of the program at self
	statusPath     string
	fetch          func(name string, w io.Writer) error
	versionOf      func(path string) (string, error)
	restart        func() error
	// The new program must be running within start, do everything the old one
	// did within timeout, and stay up for settle.
	start, timeout, settle, poll time.Duration
}

// run returns the version installed, "" when there was nothing to do.
func (u *updater) run() (string, error) {
	var list bytes.Buffer
	if err := u.fetch(release.FileName, &list); err != nil {
		return "", fmt.Errorf("主控上没有签过名的发布清单: %w", err)
	}
	r, err := release.Verify(list.Bytes(), releaseKey)
	if err != nil {
		return "", fmt.Errorf("发布清单不可信: %w", err)
	}
	before, _ := readStatus(u.statusPath)
	if r.Version == u.version {
		return "", nil
	}
	if built, err := time.Parse(time.RFC3339, u.built); err == nil && !r.Time.After(built) {
		return "", fmt.Errorf("主控上的 %s 不比现在的 %s 新", r.Version, u.version)
	}
	name := "keel-node-linux-" + runtime.GOARCH
	want, ok := r.Files[name]
	if !ok {
		return "", errors.New("发布清单里没有 " + name)
	}
	next, old := u.self+".new", u.self+".old"
	defer os.Remove(next) // no-op once renamed
	if err = u.download(name, next, want); err != nil {
		return "", err
	}
	if got, err := u.versionOf(next); err != nil {
		return "", fmt.Errorf("下载的程序跑不起来: %w", err)
	} else if got != r.Version {
		return "", fmt.Errorf("下载的程序是 %s，清单上是 %s", got, r.Version)
	}
	if err = os.Remove(old); err != nil && !os.IsNotExist(err) {
		return "", err
	}
	if err = os.Link(u.self, old); err != nil {
		return "", err
	}
	if err = os.Rename(next, u.self); err != nil {
		return "", err
	}
	started := time.Now()
	if err = u.restart(); err == nil {
		err = u.healthy(before, r.Version, started)
	}
	if err == nil {
		return r.Version, nil
	}
	if back := os.Rename(old, u.self); back != nil {
		return "", fmt.Errorf("%s 没起来（%w），换回旧版也失败: %v", r.Version, err, back)
	}
	if back := u.restart(); back != nil {
		return "", fmt.Errorf("%s 没起来（%w），已换回 %s，但重启失败: %v", r.Version, err, u.version, back)
	}
	return "", fmt.Errorf("%s 没起来，已换回 %s: %w", r.Version, u.version, err)
}

func (u *updater) download(name, path, want string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	sum := sha256.New()
	if err = u.fetch(name, io.MultiWriter(f, sum)); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("下载 %s: %w", name, err)
	}
	if got := hex.EncodeToString(sum.Sum(nil)); !strings.EqualFold(got, want) {
		return errors.New(name + " 的校验和跟发布清单对不上")
	}
	return nil
}

// healthy waits until the restarted service does what it did before: it
// runs, has every inbound that ran, and reached the master if it had.
func (u *updater) healthy(before *NodeStatus, version string, started time.Time) error {
	reason, seen := "服务没有启动", false
	for time.Since(started) < u.timeout && (seen || time.Since(started) < u.start) {
		time.Sleep(u.poll)
		s, err := readStatus(u.statusPath)
		if err != nil || s.Version != version || s.Started < started.Unix() || before != nil && s.PID == before.PID {
			continue
		}
		seen = true
		if reason = missing(before, s); reason != "" {
			continue
		}
		if time.Since(time.Unix(s.Started, 0)) >= u.settle {
			return nil
		}
		reason = "服务反复重启"
	}
	return errors.New(reason)
}

// missing names something the node did before and does not do now.
func missing(before, now *NodeStatus) string {
	if before == nil {
		return ""
	}
	if before.Master != nil && before.Master.Connected && (now.Master == nil || !now.Master.Connected) {
		return "连不上主控"
	}
	ran := map[string]bool{}
	for _, in := range before.Inbounds {
		ran[in.Type+in.Listen] = in.Running
	}
	running := 0
	for _, in := range now.Inbounds {
		if in.Running {
			running++
		} else if ran[in.Type+in.Listen] {
			return fmt.Sprintf("入站 %s %s 没起来: %s", in.Type, in.Listen, in.Error)
		}
	}
	if running == 0 && now.ConfigRev == before.ConfigRev {
		for _, r := range ran {
			if r {
				return "入站都没起来"
			}
		}
	}
	return ""
}

// newUpdater updates the installed program from the master its service talks
// to.
func newUpdater(configPath, statusPath string) (*updater, error) {
	s, err := readStatus(statusPath)
	if err != nil || s.Master == nil || s.Master.URL == "" {
		return nil, errors.New("不知道主控地址（服务要先跑起来并连着主控）")
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}
	pin, err := parseFingerprint(s.Master.Fingerprint)
	if err != nil {
		return nil, err
	}
	// The service also accepts the key the master pushed in its config; a node
	// installed with the old certificate's fingerprint needs that here too
	// once the panel has a CA certificate.
	n := &node{}
	if config, err := loadConfig(configPath, false); err == nil {
		n.config.Store(config)
	}
	client := &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment, TLSClientConfig: (&masterClient{pin: pin, node: n}).tlsConfig(),
	}}
	base := strings.TrimSuffix(s.Master.URL, "/") + "/dl/"
	return &updater{
		self: self, version: version, built: buildTime(), statusPath: statusPath,
		fetch: func(name string, w io.Writer) error {
			resp, err := client.Get(base + name)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("HTTP %d", resp.StatusCode)
			}
			_, err = io.Copy(w, io.LimitReader(resp.Body, maxBinary))
			return err
		},
		versionOf: func(path string) (string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, path, "agent", "version").Output()
			if err != nil {
				return "", err
			}
			version, _, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
			return version, nil
		},
		restart: func() error { return serviceCtl("restart") },
		start:   20 * time.Second, timeout: 90 * time.Second, settle: 10 * time.Second, poll: time.Second,
	}, nil
}

// lockUpdates lets one update run at a time; the lock ends with the process.
func lockUpdates(stateDir string) error {
	f, err := os.OpenFile(filepath.Join(stateDir, updateLock), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return errors.New("另一个更新正在进行")
	}
	return nil // f stays open on purpose
}

// agentUpdate is `agent update`.
func agentUpdate(configPath, statusPath, stateDir string) error {
	if err := lockUpdates(stateDir); err != nil {
		return err
	}
	u, err := newUpdater(configPath, statusPath)
	if err != nil {
		return err
	}
	fmt.Println("从主控下载并检查，换上后等服务恢复，要一会儿")
	installed, err := u.run()
	if err != nil {
		return err
	}
	if installed == "" {
		fmt.Println("已经是最新版本", version)
		return nil
	}
	fmt.Printf("%s → %s，服务正常\n", version, installed)
	return nil
}

// agentAutoUpdate is what the service's update request runs.
func agentAutoUpdate(configPath, statusPath, stateDir string) error {
	request := filepath.Join(stateDir, updateRequest)
	asked, err := os.ReadFile(request)
	if err != nil {
		return err
	}
	// Gone before anything else, or the path unit would start this again.
	if err = os.Remove(request); err != nil {
		return err
	}
	if err = lockUpdates(stateDir); err != nil {
		return err
	}
	outcome := filepath.Join(stateDir, updateOutcome)
	// The restarted service must not report the previous outcome as this one.
	if err = os.Remove(outcome); err != nil && !os.IsNotExist(err) {
		return err
	}
	r := updateResult{Version: string(asked)}
	u, err := newUpdater(configPath, statusPath)
	if err == nil {
		_, err = u.run()
	}
	if err != nil {
		r.Error = err.Error()
	}
	r.At = time.Now().Unix()
	content, _ := json.Marshal(r)
	if saveErr := writeFileAtomic(outcome, content, 0o600); err == nil {
		err = saveErr
	}
	return err
}

// agentEnableUpdate lets the service ask for updates: under systemd, two
// units outside its sandbox; OpenRC needs none.
func agentEnableUpdate(configPath, stateDir string) error {
	switch detectInit() {
	case "openrc":
		fmt.Println("已支持自动更新")
		return nil
	case "systemd":
	default:
		return errors.New("没找到 systemd 或 OpenRC")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}
	service := fmt.Sprintf(`[Unit]
Description=keel-node update

[Service]
Type=oneshot
ExecStart=%s agent -c %s -state-dir %s auto-update
TimeoutStartSec=15min
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
`, self, configPath, stateDir)
	path := fmt.Sprintf(`[Unit]
Description=keel-node update request

[Path]
PathExists=%s
Unit=keel-node-update.service

[Install]
WantedBy=multi-user.target
`, filepath.Join(stateDir, updateRequest))
	if err = os.WriteFile(updateUnit+".service", []byte(service), 0o644); err != nil {
		return err
	}
	if err = os.WriteFile(updateUnit+".path", []byte(path), 0o644); err != nil {
		return err
	}
	if err = run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err = run("systemctl", "enable", "--quiet", "--now", "keel-node-update.path"); err != nil {
		return err
	}
	fmt.Println("已开启自动更新")
	return nil
}
