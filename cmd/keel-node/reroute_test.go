package main

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// echoOutbound answers with its name, then echoes.
type echoOutbound struct {
	name string
	hold chan struct{} // when set, dials wait for it
}

func (o echoOutbound) dialTCP(context.Context, M.Socksaddr) (net.Conn, error) {
	if o.hold != nil {
		<-o.hold
	}
	near, far := net.Pipe()
	go func() {
		defer far.Close()
		if _, err := io.WriteString(far, o.name); err == nil {
			io.Copy(far, far)
		}
	}()
	return near, nil
}
func (o echoOutbound) listenUDP(context.Context, M.Socksaddr) (N.PacketConn, error) {
	return nil, net.ErrClosed
}

// testRouter sends media.test to media and the rest to final.
func testRouter(t *testing.T, previous *router, media, final []string) *router {
	t.Helper()
	r, err := newRouter(&Config{Route: RouteConfig{Final: final, Rules: []RuleConfig{{Name: "media", Domains: []string{"media.test"}, Outbound: media}}}}, previous)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"A", "B", "C"} {
		r.outbound[name] = echoOutbound{name: name}
		if r.health[name] = newOutboundHealth(OutboundConfig{Tag: name}); previous != nil {
			r.health[name] = previous.health[name]
		}
	}
	return r
}

type testConn struct {
	net.Conn
	t    *testing.T
	done chan struct{}
}

func relay(t *testing.T, r *router, host string) *testConn {
	client, server := net.Pipe()
	c := &testConn{client, t, make(chan struct{})}
	go func() {
		defer close(c.done)
		defer server.Close()
		r.relayTCP(context.Background(), "u", server, M.ParseSocksaddrHostPort(host, 443))
	}()
	t.Cleanup(func() { client.Close(); <-c.done })
	return c
}

func (c *testConn) expect(want string) {
	c.t.Helper()
	got := make([]byte, 1)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != want {
		c.t.Fatalf("read %q, %v; want %q", got, err, want)
	}
}

func (c *testConn) alive() bool {
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte("x")); err != nil {
		return false
	}
	got := make([]byte, 1)
	_, err := io.ReadFull(c, got)
	return err == nil
}

func (c *testConn) ended() bool {
	select {
	case <-c.done:
		return true
	case <-time.After(2 * time.Second):
		return false
	}
}

func TestRouteChangeMovesConnections(t *testing.T) {
	r1 := testRouter(t, nil, []string{"A"}, []string{"B"})
	media, other := relay(t, r1, "www.media.test"), relay(t, r1, "other.test")
	media.expect("A")
	other.expect("B")

	// Nothing or only a fallback changed: nobody is cut off.
	r2 := testRouter(t, r1, []string{"A"}, []string{"B"})
	r1.replacedBy(r2)
	r3 := testRouter(t, r2, []string{"A", "C"}, []string{"B"})
	r2.replacedBy(r3)
	if !media.alive() || !other.alive() {
		t.Fatal("a connection was closed though its outbound is the same")
	}

	r4 := testRouter(t, r3, []string{"C"}, []string{"B"})
	r3.replacedBy(r4)
	if !media.ended() {
		t.Fatal("the connection stays on the old outbound")
	}
	if !other.alive() {
		t.Fatal("a connection the change does not touch was closed")
	}
	// Even through a router loaded just before the change.
	relay(t, r3, "www.media.test").expect("C")

	// The default outbound works the same way.
	r5 := testRouter(t, r4, []string{"C"}, []string{"A"})
	r4.replacedBy(r5)
	if !other.ended() {
		t.Fatal("the connection stays on the old default")
	}
}

// An outbound dying is not a route change: what runs on it or on its
// fallback stays through reloads that leave the route alone.
func TestFallbackIsNotARouteChange(t *testing.T) {
	r1 := testRouter(t, nil, []string{"A", "C"}, []string{"B"})
	media := relay(t, r1, "media.test")
	media.expect("A")
	r1.health["A"].alive = false
	r2 := testRouter(t, r1, []string{"A", "C"}, []string{"A"}) // another route changed
	r1.replacedBy(r2)
	if !media.alive() {
		t.Fatal("closed because its outbound is marked dead")
	}
}

// A route that changes while the outbound is being dialed counts too.
func TestRouteChangeDuringDial(t *testing.T) {
	r1 := testRouter(t, nil, []string{"A"}, []string{"B"})
	hold := make(chan struct{})
	r1.outbound["A"] = echoOutbound{name: "A", hold: hold}
	c := relay(t, r1, "media.test")
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		r1.relays.mu.Lock()
		n := len(r1.relays.conns)
		r1.relays.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not tracked")
		}
	}
	r1.replacedBy(testRouter(t, r1, []string{"C"}, []string{"B"}))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("still open: ", err)
	}
	close(hold)
	if !c.ended() {
		t.Fatal("relay did not end")
	}
	if n := len(r1.relays.conns); n != 0 {
		t.Fatal(n, " connections left behind")
	}
}

func TestRouteChangeMovesUDPPackets(t *testing.T) {
	viaA, viaB := newFakePacketConn(), newFakePacketConn()
	fakes := map[string]outbound{"A": fakeOutbound{viaA}, "B": fakeOutbound{viaB}}
	r1 := &router{final: []string{"A"}, outbound: fakes, allowPrivate: true}
	u := newUDPRoutes(context.Background(), r1, "u", "A", viaA)
	defer u.Close()
	destination := M.ParseSocksaddrHostPort("quic.test", 443)
	send := func() {
		b := buf.NewPacket()
		b.WriteString("x")
		if err := u.WritePacket(b, destination); err != nil {
			t.Fatal(err)
		}
	}
	send()
	r1.replacedBy(&router{final: []string{"B"}, outbound: fakes, allowPrivate: true})
	send()
	for deadline := time.Now().Add(2 * time.Second); len(viaB.sent()) == 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if a, b := len(viaA.sent()), len(viaB.sent()); a != 1 || b != 1 {
		t.Fatalf("%d packets via A, %d via B", a, b)
	}
}
