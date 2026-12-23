package shadowaead_2022_test

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const udpPSK, udpUserKey = "AAAAAAAAAAAAAAAAAAAAAA==", "AQEBAQEBAQEBAQEBAQEBAQ=="

// udpEcho is a multi-user server on a loopback port that echoes every packet.
func udpEcho(t *testing.T) *net.UDPConn {
	t.Helper()
	service, err := shadowaead_2022.NewMultiServiceWithPassword[string]("2022-blake3-aes-128-gcm", udpPSK, 60, echoHandler{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = service.UpdateUsersWithPasswords([]string{"u"}, []string{udpUserKey}); err != nil {
		t.Fatal(err)
	}
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	go func() {
		for {
			buffer := buf.NewPacket()
			n, addr, err := server.ReadFromUDPAddrPort(buffer.FreeBytes())
			if err != nil {
				buffer.Release()
				return
			}
			buffer.Truncate(n)
			service.NewPacket(context.Background(), udpSocket{server}, buffer, M.Metadata{Source: M.SocksaddrFromNetIP(addr)})
		}
	}()
	return server
}

// switchConn is a client whose address can change under its session.
type switchConn struct{ net.Conn }

func dialUDP(t *testing.T, server *net.UDPConn) net.Conn {
	t.Helper()
	conn, err := net.Dial("udp", server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func exchange(t *testing.T, c N.PacketConn, destination M.Socksaddr, room int, payload string) string {
	t.Helper()
	b := buf.NewSize(room + len(payload) + 1024)
	b.Resize(room, 0)
	b.WriteString(payload)
	if err := c.WritePacket(b, destination); err != nil {
		t.Fatal(err)
	}
	c.(net.Conn).SetReadDeadline(time.Now().Add(3 * time.Second))
	reply := buf.NewPacket()
	defer reply.Release()
	if _, err := c.ReadPacket(reply); err != nil {
		t.Fatal(err)
	}
	return string(reply.Bytes())
}

// A packet for port 53 of a long name needs more header room than sing's
// copies leave (1024 bytes); it must be sent all the same, not panic. The
// padding is random, so many are sent.
func TestUDPHeaderRoom(t *testing.T) {
	server := udpEcho(t)
	client, err := shadowaead_2022.NewWithPassword("2022-blake3-aes-128-gcm", udpPSK+":"+udpUserKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := client.DialPacketConn(dialUDP(t, server))
	name := strings.Repeat("a", 243) + ".example.com" // 255 bytes, the most there are
	for i := 0; i < 200; i++ {
		for _, room := range []int{1024, 0} {
			if got := exchange(t, c.(N.PacketConn), M.ParseSocksaddrHostPort(name, 53), room, "x"); got != "x" {
				t.Fatalf("got %q", got)
			}
		}
	}
}

// A client whose address changes gets its replies at the new one, and a
// packet from the old one that arrives late does not turn them back.
func TestUDPReplyFollowsClient(t *testing.T) {
	server := udpEcho(t)
	client, err := shadowaead_2022.NewWithPassword("2022-blake3-aes-128-gcm", udpPSK+":"+udpUserKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	first, second := dialUDP(t, server), dialUDP(t, server)
	path := &switchConn{first}
	c := client.DialPacketConn(path).(N.PacketConn)
	destination := M.ParseSocksaddr("1.2.3.4:443")
	if got := exchange(t, c, destination, 1024, "one"); got != "one" {
		t.Fatalf("got %q", got)
	}

	held := &heldConn{Conn: first}
	path.Conn = held // sent from the old address, still on its way
	b := buf.NewSize(2048)
	b.Resize(1024, 0)
	b.WriteString("late")
	if err := c.WritePacket(b, destination); err != nil {
		t.Fatal(err)
	}
	path.Conn = second
	if got := exchange(t, c, destination, 1024, "two"); got != "two" {
		t.Fatalf("got %q", got)
	}
	first.Write(held.packet)
	reply := buf.NewPacket()
	defer reply.Release()
	if _, err := c.ReadPacket(reply); err != nil || string(reply.Bytes()) != "late" {
		t.Fatalf("the late packet's reply did not come to the new address: %q, %v", reply.Bytes(), err)
	}
}

// heldConn keeps the packet written instead of sending it.
type heldConn struct {
	net.Conn
	packet []byte
}

func (c *heldConn) Write(p []byte) (int, error) {
	c.packet = append([]byte(nil), p...)
	return len(p), nil
}
