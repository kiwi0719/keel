//go:build ss

package main

import (
	"context"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const testSSKey, testSSUserKey = "AAAAAAAAAAAAAAAAAAAAAA==", "AQEBAQEBAQEBAQEBAQEBAQ=="

// startSS runs an ss2022 UDP inbound that relays straight out.
func startSS(t *testing.T, host string) (*ssInbound, int) {
	t.Helper()
	old := currentRouter.Load()
	r, err := newRouter(&Config{Route: RouteConfig{AllowPrivate: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	currentRouter.Store(r)
	users := newRegistry("")
	configs := []UserConfig{{Name: "u", SSKey: testSSUserKey}}
	users.apply(configs)
	in, err := newSSInbound(InboundConfig{Type: "ss2022", Listen: net.JoinHostPort(host, "0"), Password: testSSKey, Network: "udp"}, &handler{users: users})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		in.close()
		currentRouter.Store(old)
	})
	if err = in.updateUsers(configs); err != nil {
		t.Fatal(err)
	}
	ss := in.(*ssInbound)
	return ss, ss.udpConn.LocalAddr().(*net.UDPAddr).Port
}

func ssClient(t *testing.T, conn net.Conn) N.NetPacketConn {
	t.Helper()
	method, err := shadowaead_2022.NewWithPassword("2022-blake3-aes-128-gcm", testSSKey+":"+testSSUserKey, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return method.DialPacketConn(conn)
}

func ssExchange(c N.NetPacketConn, to M.Socksaddr, data string) string {
	if err := c.WritePacket(packetOf(data), to); err != nil {
		return "write: " + err.Error()
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := buf.NewPacket()
	defer b.Release()
	if _, err := c.ReadPacket(b); err != nil {
		return "read: " + err.Error()
	}
	return string(b.Bytes())
}

// On a port open on every address, replies come from the one the client sent
// to: its socket takes no others.
func TestSSRepliesFromTheAddressUsed(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the machine has one loopback address")
	}
	echo := udpEcho(t)
	for _, host := range []string{"0.0.0.0", "::", "127.0.0.3"} {
		_, port := startSS(t, host)
		addresses := []string{"127.0.0.1", "127.0.0.2", "::1"}
		if host == "127.0.0.3" {
			addresses = []string{host}
		}
		for _, address := range addresses {
			conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP(address), Port: port})
			if err != nil {
				if address == "::1" {
					continue // no IPv6 here
				}
				t.Fatal(err)
			}
			c := ssClient(t, conn)
			for range 3 {
				if got := ssExchange(c, echo, "hi"); got != "hi" {
					t.Errorf("listening on %s, client to %s: %s", host, address, got)
					break
				}
			}
			conn.Close()
		}
	}
}

// An error of the port's socket does not end UDP for good.
func TestSSUDPSurvivesReadErrors(t *testing.T) {
	in, port := startSS(t, "127.0.0.1")
	echo := udpEcho(t)
	in.udpConn.SetReadDeadline(time.Now().Add(-time.Second))
	time.Sleep(50 * time.Millisecond)
	in.udpConn.SetReadDeadline(time.Time{})
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := ssClient(t, conn)
	got := ""
	for i := 0; i < 3 && got != "hi"; i++ { // the loop may be waiting
		got = ssExchange(c, echo, "hi")
	}
	if got != "hi" {
		t.Fatal(got)
	}
}

// Replies through an exit that arrive twice, damaged or from nowhere are
// passed over, and the session goes on.
func TestSSBadRepliesPassedOver(t *testing.T) {
	_, port := startSS(t, "127.0.0.1")
	echo := udpEcho(t)
	exit, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	path, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer path.Close()
	defer exit.Close()
	clients := make(chan *net.UDPAddr, 1)
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := path.ReadFromUDP(b)
			if err != nil {
				return
			}
			select {
			case clients <- from:
			default:
			}
			exit.Write(b[:n])
		}
	}()
	go func() {
		b := make([]byte, 4096)
		client := <-clients
		for {
			n, err := exit.Read(b)
			if err != nil {
				return
			}
			path.WriteToUDP([]byte("short"), client)
			path.WriteToUDP(make([]byte, 100), client)
			path.WriteToUDP(b[:n], client)
			path.WriteToUDP(b[:n], client)
			b[n-1] ^= 1
			path.WriteToUDP(b[:n], client)
		}
	}()
	r, err := newRouter(&Config{
		Route:     RouteConfig{AllowPrivate: true, Final: OutboundList{"x"}},
		Outbounds: []OutboundConfig{{Tag: "x", Type: "ss2022", Server: path.LocalAddr().String(), Password: testSSKey + ":" + testSSUserKey}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := r.outbound["x"].listenUDP(context.Background(), echo)
	if err != nil {
		t.Fatal(err)
	}
	u := newUDPRoutes(context.Background(), r, "u", "x", remote)
	defer u.Close()
	for i := range 20 {
		data := strings.Repeat("d", 1+i*50)
		if err := u.WritePacket(packetOf(data), echo); err != nil {
			t.Fatal(err)
		}
		if got := readReply(t, u); got != data {
			t.Fatalf("reply %d: %.40s", i, got)
		}
	}
	// A long name on port 53, whose header may not fit the room there is.
	long := M.ParseSocksaddrHostPort(strings.Repeat("a", 243)+".example.com", 53)
	for range 200 {
		if err := u.WritePacket(packetOf("x"), long); err != nil || u.closed() {
			t.Fatalf("long name: %v, session closed %v", err, u.closed())
		}
	}
}
