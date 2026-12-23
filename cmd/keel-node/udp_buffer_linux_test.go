package main

import (
	"context"
	"net"
	"strconv"
	"syscall"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
)

func receiveBuffer(t *testing.T, conn any) int {
	t.Helper()
	raw, err := conn.(syscall.Conn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var size int
	if cerr := raw.Control(func(fd uintptr) { size, err = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF) }); cerr != nil || err != nil {
		t.Fatal(cerr, err)
	}
	return size
}

// Every UDP socket a session reads from has room for a burst, as far as the
// system allows. Linux reports twice the size asked for.
func TestUDPSocketsHaveRoomForBursts(t *testing.T) {
	limit, err := strconv.Atoi(readFields("/proc/sys/net/core/rmem_max")[0])
	if err != nil {
		t.Fatal(err)
	}
	want := 2 * min(udpSessionBuffer, limit)
	d := &directOutbound{ipv4Only: true}
	direct, err := d.listenUDP(context.Background(), M.ParseSocksaddr("192.0.2.1:443"))
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	if got := receiveBuffer(t, direct.(*udpOutbound).UDPConn); got != want {
		t.Errorf("direct: %d, want %d", got, want)
	}
	forSOCKS, err := d.ListenPacket(context.Background(), M.Socksaddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer forSOCKS.Close()
	if got := receiveBuffer(t, forSOCKS); got != want {
		t.Errorf("socks: %d, want %d", got, want)
	}
	r, err := newRouter(&Config{Outbounds: []OutboundConfig{{Tag: "x", Type: "ss2022", Server: "127.0.0.1:9", Password: "AAAAAAAAAAAAAAAAAAAAAA=="}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	exit, err := r.outbound["x"].listenUDP(context.Background(), M.ParseSocksaddr("192.0.2.1:443"))
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()
	if got := receiveBuffer(t, exit.(*ssPacketConn).idle.conn.(*net.UDPConn)); got != want {
		t.Errorf("exit: %d, want %d", got, want)
	}
}
