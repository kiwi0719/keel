//go:build ss

package main

import (
	"errors"
	"net"
	"net/netip"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// maxReplyAddrs bounds udpReplies.from. A machine has a few addresses, but a
// whole IPv6 prefix can be routed to one.
const maxReplyAddrs = 256

// udpReplies receives on an inbound's UDP port and says, for each packet, what
// its session's replies go out through. On a port open on every address of the
// machine the system would send them from the default route's address, and a
// client that used another one drops them: nothing it sent went there.
type udpReplies struct {
	conn *net.UDPConn
	any  *udpReply                // the system picks the address
	info *packetInfo              // nil when it need not or cannot be asked for
	oob  []byte                   // the packet's control data
	from map[netip.Addr]*udpReply // by the address the client used
}

func newUDPReplies(conn *net.UDPConn) *udpReplies {
	r := &udpReplies{conn: conn, any: &udpReply{PacketConn: bufio.NewPacketConn(conn), conn: conn}}
	if local, ok := conn.LocalAddr().(*net.UDPAddr); ok && local.IP.IsUnspecified() {
		if r.info = newPacketInfo(conn); r.info != nil {
			r.oob = make([]byte, r.info.size())
			r.from = make(map[netip.Addr]*udpReply)
		}
	}
	return r
}

// read receives one packet, for the one goroutine that serves the port.
func (r *udpReplies) read(p []byte) (n int, addr netip.AddrPort, reply *udpReply, err error) {
	if r.info == nil {
		n, addr, err = r.conn.ReadFromUDPAddrPort(p)
		return n, addr, r.any, err
	}
	n, oobn, _, addr, err := r.conn.ReadMsgUDPAddrPort(p, r.oob)
	if err != nil {
		return n, addr, nil, err
	}
	return n, addr, r.replyFrom(r.info.destination(r.oob[:oobn])), nil
}

func (r *udpReplies) replyFrom(local netip.Addr) *udpReply {
	if !local.IsGlobalUnicast() && !local.IsLoopback() {
		return r.any // unknown, or no address to send from (broadcast, link-local)
	}
	reply := r.from[local]
	if reply == nil {
		if len(r.from) >= maxReplyAddrs {
			clear(r.from) // sessions keep theirs
		}
		reply = &udpReply{PacketConn: r.any.PacketConn, conn: r.conn, oob: r.info.source(local)}
		r.from[local] = reply
	}
	return reply
}

// udpReply writes to clients from one of the machine's addresses.
type udpReply struct {
	N.PacketConn
	conn *net.UDPConn
	oob  []byte // names the address to send from; nil leaves it to the system
}

// WritePacket drops a packet that cannot be sent: an error would end the
// session it is a reply in.
func (r *udpReply) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	_, _, err := r.conn.WriteMsgUDPAddrPort(buffer.Bytes(), r.oob, destination.AddrPort())
	if err != nil && r.oob != nil && !errors.Is(err, net.ErrClosed) {
		// The address may have been taken off the machine since.
		_, err = r.conn.WriteToUDPAddrPort(buffer.Bytes(), destination.AddrPort())
	}
	if undeliverable(err) {
		return nil
	}
	return err
}
