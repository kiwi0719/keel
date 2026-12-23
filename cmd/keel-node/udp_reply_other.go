//go:build ss && !linux

package main

import (
	"net"
	"net/netip"
)

// packetInfo is only there on Linux, where nodes run; elsewhere the system
// picks the address replies are sent from.
type packetInfo struct{}

func newPacketInfo(*net.UDPConn) *packetInfo      { return nil }
func (*packetInfo) size() int                     { return 0 }
func (*packetInfo) destination([]byte) netip.Addr { return netip.Addr{} }
func (*packetInfo) source(netip.Addr) []byte      { return nil }
