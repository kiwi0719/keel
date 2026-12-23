//go:build ss

package main

import (
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

// packetInfo reads and writes the control data that names the machine's end
// of a UDP packet.
type packetInfo struct {
	v6 bool // an IPv6 socket, which takes IPv4 packets as well
}

// newPacketInfo has the socket report where each packet was sent to, or
// returns nil if it does not.
func newPacketInfo(conn *net.UDPConn) *packetInfo {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil
	}
	var info *packetInfo
	raw.Control(func(fd uintptr) {
		if syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_RECVPKTINFO, 1) == nil {
			info = &packetInfo{v6: true}
		} else if syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1) == nil {
			info = &packetInfo{}
		}
	})
	return info
}

func (i *packetInfo) size() int { return syscall.CmsgSpace(syscall.SizeofInet6Pktinfo) }

// destination returns the address the packet was sent to, or the zero Addr.
func (i *packetInfo) destination(oob []byte) netip.Addr {
	// The one kind of message asked for is the only one there; parsed in
	// place, as syscall.ParseSocketControlMessage allocates for each packet.
	if len(oob) < syscall.CmsgLen(0) {
		return netip.Addr{}
	}
	header := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
	data := oob[syscall.CmsgLen(0):]
	switch {
	case header.Level == syscall.IPPROTO_IPV6 && header.Type == syscall.IPV6_PKTINFO && len(data) >= syscall.SizeofInet6Pktinfo:
		return netip.AddrFrom16((*syscall.Inet6Pktinfo)(unsafe.Pointer(&data[0])).Addr).Unmap()
	case header.Level == syscall.IPPROTO_IP && header.Type == syscall.IP_PKTINFO && len(data) >= syscall.SizeofInet4Pktinfo:
		return netip.AddrFrom4((*syscall.Inet4Pktinfo)(unsafe.Pointer(&data[0])).Spec_dst)
	}
	return netip.Addr{}
}

// source returns the control data that sends a packet from addr.
func (i *packetInfo) source(addr netip.Addr) []byte {
	size := syscall.SizeofInet4Pktinfo
	if i.v6 {
		size = syscall.SizeofInet6Pktinfo
	}
	oob := make([]byte, syscall.CmsgSpace(size))
	header := (*syscall.Cmsghdr)(unsafe.Pointer(&oob[0]))
	header.SetLen(syscall.CmsgLen(size))
	data := unsafe.Pointer(&oob[syscall.CmsgLen(0)])
	if i.v6 {
		header.Level, header.Type = syscall.IPPROTO_IPV6, syscall.IPV6_PKTINFO
		(*syscall.Inet6Pktinfo)(data).Addr = addr.As16() // IPv4 as ::ffff:a.b.c.d
	} else {
		header.Level, header.Type = syscall.IPPROTO_IP, syscall.IP_PKTINFO
		(*syscall.Inet4Pktinfo)(data).Spec_dst = addr.As4()
	}
	return oob
}
