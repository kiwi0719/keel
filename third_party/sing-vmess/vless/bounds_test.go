package vless

import (
	"bytes"
	"net"
	"runtime/debug"
	"testing"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
)

func TestReadAddonsRejectsOversizedLengths(t *testing.T) {
	for _, in := range [][]byte{
		{0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01},
		{0x12, 0x7f, 'x'},
	} {
		if _, err := readAddons(bytes.NewReader(in)); err == nil {
			t.Errorf("readAddons(%x) accepted an oversized length", in)
		}
	}
	addons, err := readAddons(bytes.NewReader(append([]byte{0x0a, 16}, "xtls-rprx-vision"...)))
	if err != nil || addons.Flow != "xtls-rprx-vision" {
		t.Fatalf("valid flow: %v %+v", err, addons)
	}
}

func TestFilterTLSShortSessionID(t *testing.T) {
	c := &VisionConn{logger: logger.NOP(), numberOfPacketToFilter: 8}
	hello := make([]byte, 80)
	hello[0], hello[1], hello[2], hello[3], hello[4], hello[5] = 22, 3, 3, 0x10, 0, 2
	hello[43] = 255              // session id length past the end of the record
	c.filterTLS([][]byte{hello}) // must not panic
}

func TestUnPaddingHeaderAcrossReads(t *testing.T) {
	c := &VisionConn{logger: logger.NOP(), remainingContent: 0, remainingPadding: 0}
	// block header: command 0, 3 bytes of content, 0 padding; split after 2 bytes
	got := c.unPadding([]byte{0, 0})
	if len(got) != 0 || len(c.headerCarry) != 2 {
		t.Fatalf("first part: %d buffers, carry %d", len(got), len(c.headerCarry))
	}
	got = c.unPadding([]byte{3, 0, 0, 'a', 'b', 'c'})
	if len(got) != 1 || string(got[0].Bytes()) != "abc" {
		t.Fatalf("second part: %v", got)
	}
}

func TestVisionPaddingIsZeroed(t *testing.T) {
	// Leave dirty buffers in the pool, as earlier connections would.
	for i := 0; i < 64; i++ {
		b := buf.NewSize(2048)
		b.Extend(b.FreeLen())
		for j := range b.Bytes() {
			b.Bytes()[j] = 0xAA
		}
		b.Release()
	}
	c := &VisionConn{logger: logger.NOP(), isTLS: true}
	for i := 0; i < 32; i++ {
		out := c.padding(nil, commandPaddingContinue)
		pad := out.Bytes()[5:] // command, content length, padding length
		for _, x := range pad {
			if x != 0 {
				t.Fatalf("padding carries leftover byte %#x", x)
			}
		}
		out.Release()
	}
}

// emptyBlocks is a connection sending n padding blocks without content, one
// per read, and then one with "done".
type emptyBlocks struct {
	net.Conn
	n, sent int
}

func (c *emptyBlocks) Read(p []byte) (int, error) {
	c.sent++
	switch {
	case c.sent == 1:
		return copy(p, make([]byte, 16+5)), nil // the user's UUID (zero) comes first
	case c.sent <= c.n:
		return copy(p, make([]byte, 5)), nil
	default:
		return copy(p, append([]byte{commandPaddingEnd, 0, 4, 0, 0}, "done"...)), nil
	}
}

func TestVisionEmptyBlocksTakeNoStack(t *testing.T) {
	defer debug.SetMaxStack(debug.SetMaxStack(1 << 20)) // past it the process dies
	for _, size := range []int{1024, 2 * xrayChunkSize} {
		conn := &emptyBlocks{n: 200_000}
		c := &VisionConn{
			Conn: conn, reader: bufio.NewChunkReader(conn, xrayChunkSize), logger: logger.NOP(),
			numberOfPacketToFilter: 8, remainingServerHello: -1, withinPaddingBuffers: true, remainingContent: -1, remainingPadding: -1,
		}
		p := make([]byte, size)
		if n, err := c.Read(p); err != nil || string(p[:n]) != "done" {
			t.Fatalf("read %q: %v", p[:n], err)
		}
	}
}
