package main

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func packetOf(data string) *buf.Buffer {
	b := buf.NewPacket()
	b.Resize(1024, 0)
	b.WriteString(data)
	return b
}

func udpEcho(t *testing.T) M.Socksaddr {
	t.Helper()
	echo, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			echo.WriteTo(b[:n], from)
		}
	}()
	return M.SocksaddrFromNet(echo.LocalAddr()).Unwrap()
}

// readReply reads one packet of the session, or fails after a while.
func readReply(t *testing.T, u *udpRoutes) string {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		b := buf.NewPacket()
		defer b.Release()
		if _, err := u.ReadPacket(b); err != nil {
			got <- "error: " + err.Error()
			return
		}
		got <- string(b.Bytes())
	}()
	select {
	case s := <-got:
		return s
	case <-time.After(5 * time.Second):
		return "no reply"
	}
}

// A packet the socket will not send is dropped; the session, with its other
// destinations and its port, goes on.
func TestUndeliverablePacketKeepsSession(t *testing.T) {
	r, err := newRouter(&Config{Route: RouteConfig{AllowPrivate: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	echo := udpEcho(t)
	out, tag, _ := r.pick(echo)
	remote, err := out.listenUDP(context.Background(), echo)
	if err != nil {
		t.Fatal(err)
	}
	u := newUDPRoutes(context.Background(), r, "u", tag, remote)
	defer u.Close()
	big := buf.NewSize(70000)
	big.Extend(66000)
	if err := u.WritePacket(big, echo); err != nil {
		t.Errorf("too long a packet: %v", err)
	}
	if err := u.WritePacket(packetOf("x"), M.ParseSocksaddr("127.0.0.1:0")); err != nil {
		t.Errorf("port 0: %v", err)
	}
	if err := u.WritePacket(packetOf("still here"), echo); err != nil {
		t.Fatal(err)
	}
	if got := readReply(t, u); got != "still here" {
		t.Fatalf("after them: %s", got)
	}
}

// oddRemote is a remote whose packet code panics, or whose server is down for
// the first reads.
type oddRemote struct {
	*fakePacketConn
	refused int
}

func (c *oddRemote) WritePacket(b *buf.Buffer, _ M.Socksaddr) error {
	b.ExtendHeader(4096)
	return nil
}

func (c *oddRemote) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	if c.refused > 0 {
		c.refused--
		return M.Socksaddr{}, &net.OpError{Op: "read", Net: "udp", Err: syscall.ECONNREFUSED}
	}
	return c.fakePacketConn.ReadPacket(b)
}

var _ N.PacketConn = (*oddRemote)(nil)

func TestUDPRemoteTroubleIsContained(t *testing.T) {
	remote := &oddRemote{fakePacketConn: newFakePacketConn(), refused: 3}
	r := &router{final: []string{"A"}, outbound: map[string]outbound{"A": fakeOutbound{}}, health: map[string]*outboundHealth{}, allowPrivate: true}
	u := newUDPRoutes(context.Background(), r, "u", "A", remote)
	from := M.ParseSocksaddr("1.2.3.4:443")
	remote.in <- from
	if got := readReply(t, u); got != "x" {
		t.Fatalf("after refusals: %s", got)
	}
	u.WritePacket(packetOf("x"), from) // panics, which must cost the session only
	if !u.closed() {
		t.Fatal("the session goes on after a panic")
	}
}

// Removing a user must not wait for a client of theirs that stopped reading:
// closing one stream does, until its session is closed.
func TestCloseAllSessionsFirst(t *testing.T) {
	for range 20 { // map order
		u := newRegistryWith("u")
		gone := make(chan struct{})
		u.track(sessionConn{&stuckSession{gone}})
		for range 5 {
			u.track(&stuckStream{gone})
		}
		done := make(chan struct{})
		go func() { u.closeAll(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("closeAll waits for a stream")
		}
	}
}

type stuckSession struct{ gone chan struct{} }

func (s *stuckSession) Close() error { close(s.gone); return nil }

type stuckStream struct{ gone chan struct{} }

func (s *stuckStream) Close() error { <-s.gone; return nil }

func newRegistryWith(name string) *userState {
	r := newRegistry("")
	r.apply([]UserConfig{{Name: name}})
	return r.users[name]
}
