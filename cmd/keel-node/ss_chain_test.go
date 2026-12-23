//go:build ss

package main

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// UDP from an entry through its ss2022 outbound to an exit's inbound and
// back: both ends put headers in front of the packet, in whatever room the
// layers around them left, and the session ends with the port's timeout.
func TestUDPThroughAnExit(t *testing.T) {
	shortUDPTimeouts(t, 500*time.Millisecond, time.Second)
	echo, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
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

	const psk, key = "AAAAAAAAAAAAAAAAAAAAAA==", "AQEBAQEBAQEBAQEBAQEBAQ=="
	old := currentRouter.Load()
	defer currentRouter.Store(old)
	exitRouter, err := newRouter(&Config{Route: RouteConfig{IPv4Only: true, AllowPrivate: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	currentRouter.Store(exitRouter) // what the exit's inbound relays with
	free, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := free.LocalAddr().String()
	free.Close()
	users := newRegistry("")
	configs := []UserConfig{{Name: "n1x2", SSKey: key, Shared: true}}
	users.apply(configs)
	in, err := newSSInbound(InboundConfig{Type: "ss2022", Listen: listen, Password: psk, Network: "udp"}, &handler{users: users})
	if err != nil {
		t.Fatal(err)
	}
	defer in.close()
	if err = in.updateUsers(configs); err != nil {
		t.Fatal(err)
	}

	entry, err := newRouter(&Config{
		Route:     RouteConfig{IPv4Only: true, AllowPrivate: true, Final: OutboundList{"x2"}},
		Outbounds: []OutboundConfig{{Tag: "x2", Type: "ss2022", Server: listen, Password: psk + ":" + key}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dest := M.SocksaddrFromNet(echo.LocalAddr()).Unwrap()
	remote, err := entry.outbound["x2"].listenUDP(context.Background(), dest)
	if err != nil {
		t.Fatal(err)
	}
	routes := newUDPRoutes(context.Background(), entry, "u1", "x2", remote)
	defer routes.Close()
	for _, size := range []int{1, 60, 1200, 1400} {
		b := buf.NewPacket()
		b.Resize(N.CalculateFrontHeadroom(routes)+256, 0) // the room sing's copy leaves
		b.Extend(size)
		if err := routes.WritePacket(b, dest); err != nil {
			t.Fatal(err)
		}
		reply := make(chan int, 1)
		go func() {
			r := buf.NewPacket()
			defer r.Release()
			if _, err := routes.ReadPacket(r); err == nil {
				reply <- r.Len()
			}
		}()
		select {
		case n := <-reply:
			if n != size {
				t.Fatalf("%d bytes came back from a %d-byte packet", n, size)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("no reply to a %d-byte packet", size)
		}
	}
	u := users.lookup("n1x2")
	open := func() int { u.connMu.Lock(); defer u.connMu.Unlock(); return len(u.conns) }
	if open() != 1 {
		t.Fatalf("%d sessions on the exit, want 1", open())
	}
}
