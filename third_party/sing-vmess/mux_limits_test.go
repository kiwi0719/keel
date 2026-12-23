package vmess

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// userHandler is muxTestHandler for one user's sessions.
type userHandler struct {
	*muxTestHandler
	queued *atomic.Int64
	limit  int64
}

func (h userHandler) UploadQueue(context.Context) (*atomic.Int64, int64) { return h.queued, h.limit }

func muxUserPair(t *testing.T, queued *atomic.Int64, limit int64) (net.Conn, *muxTestHandler) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	h := &muxTestHandler{tcp: make(chan net.Conn, 8), udp: make(chan N.PacketConn, 8)}
	ended := make(chan struct{})
	go func() {
		HandleMuxConnection(context.Background(), server, M.Socksaddr{}, userHandler{h, queued, limit})
		close(ended)
	}()
	t.Cleanup(func() {
		client.Close()
		server.Close()
		h.access.Lock()
		for _, c := range h.conns {
			c.Close() // drops what is queued
		}
		h.access.Unlock()
		<-ended
	})
	return client, h
}

// Uploads one user leaves stuck stop neither another user's uploads nor their
// UDP, whose packets are dropped where a TCP sub-stream would wait.
func TestMuxStuckUploadsStopNobodyElse(t *testing.T) {
	oldTotal, oldShare := MuxTotalBuffer, MuxUserShare
	MuxTotalBuffer, MuxUserShare = 512<<10, 64<<10
	t.Cleanup(func() { MuxTotalBuffer, MuxUserShare = oldTotal, oldShare }) // after the sessions'
	const limit, frame = 256 << 10, 16000 + muxItemOverhead
	var stuckUser, otherUser atomic.Int64
	for i := 0; i < 20; i++ {
		c, _ := muxUserPair(t, &stuckUser, limit)
		go func() {
			c.Write(muxFrame(1, StatusNew, OptionData, NetworkTCP, muxTarget, make([]byte, 16000)))
			for i := 0; i < 8; i++ {
				c.Write(muxFrame(1, StatusKeep, OptionData, 0, M.Socksaddr{}, make([]byte, 16000)))
			}
		}()
	}
	for deadline := time.Now().Add(5 * time.Second); stuckUser.Load() < limit-frame && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if n := stuckUser.Load(); n < limit-frame || n > limit+20*frame {
		t.Fatalf("the stuck user holds %d KiB, limit %d KiB", n>>10, limit>>10)
	}
	muxQueued.Add(int64(MuxTotalBuffer)) // others filled the rest
	defer muxQueued.Add(int64(-MuxTotalBuffer))

	c, h := muxUserPair(t, &otherUser, limit)
	const packets = 20
	go func() {
		c.Write(muxFrame(1, StatusNew, OptionData, NetworkUDP, muxTarget, make([]byte, 1200)))
		for i := 1; i < packets; i++ {
			c.Write(muxFrame(1, StatusKeep, OptionData, 0, M.Socksaddr{}, make([]byte, 1200)))
		}
		c.Write(muxFrame(2, StatusNew, OptionData, NetworkTCP, muxTarget, make([]byte, 16000)))
		for i := 0; i < 50; i++ {
			c.Write(muxFrame(2, StatusKeep, OptionData, 0, M.Socksaddr{}, make([]byte, 16000)))
		}
	}()
	// The packets wait unread while the upload goes through.
	udp := <-h.udp
	if got := readAll(t, <-h.tcp, 51*16000); len(got) != 51*16000 {
		t.Fatalf("the upload gave %d bytes", len(got))
	}
	for i := 0; i < packets; i++ {
		read := make(chan error, 1)
		go func() {
			b := buf.NewPacket()
			defer b.Release()
			_, err := udp.ReadPacket(b)
			read <- err
		}()
		select {
		case err := <-read:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%d of %d packets arrived", i, packets)
		}
	}
}

// slowConn gives other writers every chance to get between two writes.
type slowConn struct {
	net.Conn
	wrote sync.Once
}

func (c *slowConn) Write(b []byte) (int, error) {
	c.wrote.Do(func() { time.Sleep(20 * time.Millisecond) })
	n, err := c.Conn.Write(b)
	time.Sleep(10 * time.Microsecond)
	return n, err
}

// Frames of sub-streams that write at once, through Write and WriteBuffer,
// arrive whole.
func TestMuxFramesStayWhole(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	h := &muxTestHandler{tcp: make(chan net.Conn, 8), udp: make(chan N.PacketConn, 8)}
	go HandleMuxConnection(context.Background(), &slowConn{Conn: server}, M.Socksaddr{}, h)
	const streams, frames, size = 4, 50, 20000
	for id := uint16(1); id <= streams; id++ {
		client.Write(muxFrame(id, StatusNew, 0, NetworkTCP, muxTarget, nil))
		conn := (<-h.tcp).(*serverMuxConn)
		go func() {
			data := bytes.Repeat([]byte{byte(conn.sessionID)}, size)
			for i := 0; i < frames; i++ {
				if conn.sessionID%2 == 0 {
					conn.Write(data)
					continue
				}
				b := buf.NewSize(conn.FrontHeadroom() + size)
				b.Resize(conn.FrontHeadroom(), 0)
				b.Write(data)
				conn.WriteBuffer(b)
			}
		}()
	}
	client.SetReadDeadline(time.Now().Add(20 * time.Second))
	for i := 0; i < streams*frames; i++ {
		var header [8]byte
		if _, err := io.ReadFull(client, header[:]); err != nil {
			t.Fatal(err)
		}
		id, length := binary.BigEndian.Uint16(header[2:]), binary.BigEndian.Uint16(header[6:])
		if binary.BigEndian.Uint16(header[0:]) != 4 || id < 1 || id > streams || length != size {
			t.Fatalf("frame %d: header % x", i, header)
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(client, data); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(data, bytes.Repeat([]byte{byte(id)}, size)) {
			t.Fatalf("frame %d of stream %d holds another's data", i, id)
		}
	}
}
