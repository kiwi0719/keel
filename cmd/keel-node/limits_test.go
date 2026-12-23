package main

import (
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func shortUDPTimeouts(t *testing.T, dns, quic time.Duration) {
	oldDNS, oldQUIC := udpTimeoutDNS, udpTimeoutQUIC
	udpTimeoutDNS, udpTimeoutQUIC = dns, quic
	t.Cleanup(func() { udpTimeoutDNS, udpTimeoutQUIC = oldDNS, oldQUIC })
}

// readUntilIdle returns how long a read waits before the session times out.
func readUntilIdle(t *testing.T, c interface {
	ReadPacket(*buf.Buffer) (M.Socksaddr, error)
}) time.Duration {
	start := time.Now()
	b := buf.NewPacket()
	defer b.Release()
	if _, err := c.ReadPacket(b); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("read ended with %v, want a timeout", err)
	}
	return time.Since(start)
}

func TestUDPIdleFollowsThePorts(t *testing.T) {
	shortUDPTimeouts(t, 100*time.Millisecond, 400*time.Millisecond)
	d := &directOutbound{ipv4Only: true, allowPrivate: true}
	open := func(port uint16) *udpOutbound {
		c, err := d.listenUDP(context.Background(), M.ParseSocksaddrHostPort("127.0.0.1", port))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c.(*udpOutbound)
	}
	if got := readUntilIdle(t, open(53)); got < 80*time.Millisecond || got > 300*time.Millisecond {
		t.Errorf("a DNS session idled out after %v", got)
	}
	// A packet to another port raises the timeout of a read already waiting,
	// and one back to port 53 does not lower it again.
	c := open(53)
	go func() {
		time.Sleep(30 * time.Millisecond)
		c.WritePacket(packet("q"), M.ParseSocksaddrHostPort("127.0.0.1", 443))
		c.WritePacket(packet("q"), M.ParseSocksaddrHostPort("127.0.0.1", 53))
	}()
	if got := readUntilIdle(t, c); got < 380*time.Millisecond {
		t.Errorf("a session used for QUIC too idled out after %v", got)
	}
	if udpTimeoutFor(27015) != udpTimeout || udpTimeoutFor(0) != udpTimeout {
		t.Error("other ports keep the long timeout")
	}
}

// deadlineRecorder keeps the last read deadline set.
type deadlineRecorder struct {
	mu sync.Mutex
	at time.Time
}

func (r *deadlineRecorder) SetReadDeadline(t time.Time) error {
	r.mu.Lock()
	r.at = t
	r.mu.Unlock()
	return nil
}

func TestUDPIdleRaiseIsNotUndoneByARead(t *testing.T) {
	for range 2000 {
		r := &deadlineRecorder{}
		i := newUDPIdle(r, 53)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); i.reading() }()
		go func() { defer wg.Done(); i.sending(9999) }()
		wg.Wait()
		if left := time.Until(r.at); left < udpTimeout-time.Minute {
			t.Fatalf("the read's shorter timeout won: %v left", left)
		}
	}
}

func TestSharedUserConnectionCap(t *testing.T) {
	oldUser, oldShared := maxUserConns, maxSharedConns
	maxUserConns, maxSharedConns = 1, 3
	defer func() { maxUserConns, maxSharedConns = oldUser, oldShared }()
	r := newRegistry("")
	r.apply([]UserConfig{{Name: "u1"}, {Name: "n1x2", Shared: true}})
	for name, limit := range map[string]int{"u1": 1, "n1x2": 3} {
		u := r.lookup(name)
		for i := range limit {
			if u.full() {
				t.Fatalf("%s full at %d connections, limit %d", name, i, limit)
			}
			u.track(nopCloser{i})
		}
		if !u.full() {
			t.Fatalf("%s not full at its limit %d", name, limit)
		}
	}
	// A config that drops the mark takes effect on the running user.
	r.apply([]UserConfig{{Name: "u1"}, {Name: "n1x2"}})
	if u := r.lookup("n1x2"); u.shared.Load() {
		t.Fatal("still shared after the config changed")
	}
}

func TestSharedConnsFitTheMemoryLimit(t *testing.T) {
	old := maxSharedConns
	defer func() { maxSharedConns = old }()
	for limit, want := range map[int64]int{
		math.MaxInt64: old, // no limit known
		64 << 20:      maxUserConns,
		256 << 20:     4096,
		1 << 30:       16384,
		64 << 30:      65536,
	} {
		maxSharedConns = old
		if setSharedConns(limit); maxSharedConns != want {
			t.Errorf("memory limit %d MiB: %d connections, want %d", limit>>20, maxSharedConns, want)
		}
	}
}

// swapResolver answers the direct outbound's lookups with f for one test.
func swapResolver(t *testing.T, f *fakeLookup) {
	old := resolver
	resolver = newTestCache(f)
	t.Cleanup(func() { resolver = old })
}

func TestOwnServersUseTheDNSCache(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, c)
		}
	}()
	f := &fakeLookup{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	swapResolver(t, f)
	server := M.ParseSocksaddrHostPort("exit.test", uint16(ln.Addr().(*net.TCPAddr).Port))
	// Private addresses stay allowed here: the config names these servers.
	d := &directOutbound{ipv4Only: true}
	for range 5 {
		for name, dial := range map[string]func() (net.Conn, error){
			"dialServer":  func() (net.Conn, error) { return d.dialServer(context.Background(), server) },
			"DialContext": func() (net.Conn, error) { return d.DialContext(context.Background(), "tcp", server) },
			"udp":         func() (net.Conn, error) { return dialOwn(context.Background(), "udp4", server, true) },
		} {
			c, err := dial()
			if err != nil {
				t.Fatal(name, err)
			}
			c.Close()
		}
	}
	if n := f.calls.Load(); n != 1 {
		t.Fatalf("%d lookups for one server, want 1", n)
	}
}

func TestDNSCacheOutlivesAFailingResolver(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")
	f := &fakeLookup{addrs: []netip.Addr{addr}}
	c := newTestCache(f)
	key := dnsKey{"exit.test", false}
	expire := func() {
		c.mu.Lock()
		c.entries[key].expires = time.Now().Add(-time.Second)
		c.mu.Unlock()
	}
	resolve := func() ([]netip.Addr, error) { return c.resolve(context.Background(), "exit.test", false, time.Second) }
	if _, err := resolve(); err != nil {
		t.Fatal(err)
	}
	f.addrs, f.err = nil, &net.DNSError{Err: "server misbehaving", IsTemporary: true}
	for range 3 { // stays usable across several failed refreshes
		expire()
		if got, err := resolve(); err != nil || len(got) != 1 || got[0] != addr {
			t.Fatalf("resolver down: %v %v, want the last answer", got, err)
		}
	}
	// Not for ever, counted from when the resolver last answered.
	c.mu.Lock()
	c.entries[key].at = time.Now().Add(-dnsStale)
	c.mu.Unlock()
	expire()
	if _, err := resolve(); err == nil {
		t.Fatal("an answer older than dnsStale was used")
	}
}

func TestDNSCacheForgetsANameThatIsGone(t *testing.T) {
	f := &fakeLookup{addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}
	c := newTestCache(f)
	c.resolve(context.Background(), "gone.test", false, time.Second)
	f.addrs, f.err = nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	c.mu.Lock()
	c.entries[dnsKey{"gone.test", false}].expires = time.Now().Add(-time.Second)
	c.mu.Unlock()
	if _, err := c.resolve(context.Background(), "gone.test", false, time.Second); err == nil {
		t.Fatal("a name that no longer exists still resolved")
	}
}
