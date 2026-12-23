package vless

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
)

// Both directions look for the inner TLS handshake at once, and what each
// side sent arrives whole. The race detector is what fails without the lock.
func TestVisionFiltersBothWaysAtOnce(t *testing.T) {
	newConn := func(conn net.Conn) *VisionConn {
		return &VisionConn{
			Conn: conn, netConn: conn, logger: logger.NOP(), userUUID: [16]byte{1},
			reader: bufio.NewChunkReader(conn, xrayChunkSize), writer: bufio.NewVectorisedWriter(conn),
			input: new(bytes.Reader), rawInput: new(bytes.Buffer),
			numberOfPacketToFilter: 8, remainingServerHello: -1, isPadding: true, writeUUID: true,
			withinPaddingBuffers: true, remainingContent: -1, remainingPadding: -1,
		}
	}
	for round := 0; round < 50; round++ {
		a, b := tcpPair(t)
		var wg sync.WaitGroup
		for _, c := range []*VisionConn{newConn(a), newConn(b)} {
			c := c
			wg.Add(2)
			go func() {
				defer wg.Done()
				for i := 0; i < 20; i++ {
					if _, err := c.Write(bytes.Repeat([]byte{byte(i)}, 100)); err != nil {
						t.Error(err)
						return
					}
				}
			}()
			go func() {
				defer wg.Done()
				got := make([]byte, 2000)
				if _, err := io.ReadFull(c, got); err != nil {
					t.Error(err)
					return
				}
				for i, v := range got {
					if int(v) != i/100 {
						t.Errorf("byte %d is %d", i, v)
						return
					}
				}
			}()
		}
		wg.Wait()
		a.Close()
		b.Close()
	}
}
