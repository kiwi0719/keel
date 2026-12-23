package session

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/anytls/sing-anytls/padding"
	"github.com/sagernet/sing/common/atomic"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

// rawServer runs a server session whose client is the test itself, frame by
// frame.
func rawServer(t *testing.T, onNewStream func(*Stream), queued *atomic.Int64, limit int64) (net.Conn, *Session) {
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
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	var pad atomic.TypedValue[*padding.PaddingFactory]
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &pad)
	server := NewServerSession(conn, onNewStream, &pad, logger.NOP())
	server.LimitUser(queued, limit)
	ended := make(chan struct{})
	go func() {
		server.Run()
		close(ended)
	}()
	t.Cleanup(func() {
		server.Close()
		client.Close()
		<-ended
		for server.handling.Load() > 0 {
			time.Sleep(time.Millisecond)
		}
	})
	client.Write(rawFrame(cmdSettings, 0, []byte("v=2\npadding-md5="+pad.Load().Md5)))
	return client, server
}

func rawFrame(cmd byte, sid uint32, data []byte) []byte {
	b := []byte{cmd}
	b = binary.BigEndian.AppendUint32(b, sid)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

// Uploads one user leaves stuck, as many as they like, stop neither other
// users' nor that user's own sessions that are read.
func TestStuckUploadsStopNobodyElse(t *testing.T) {
	oldTotal, oldShare := TotalBuffer, UserShare
	TotalBuffer, UserShare = 512<<10, 64<<10
	t.Cleanup(func() { TotalBuffer, UserShare = oldTotal, oldShare }) // after the sessions'

	var stuckUser, otherUser atomic.Int64
	stuck := func(s *Stream) { // reads nothing while the session lasts
		<-s.sess.die
		s.Close()
	}
	upload := func(c net.Conn, frames int) {
		c.Write(rawFrame(cmdSYN, 1, nil))
		for i := 0; i < frames; i++ {
			if _, err := c.Write(rawFrame(cmdPSH, 1, make([]byte, 16000))); err != nil {
				return
			}
		}
	}
	const limit = 256 << 10
	for i := 0; i < 20; i++ {
		c, _ := rawServer(t, stuck, &stuckUser, limit)
		go upload(c, 8)
	}
	for deadline := time.Now().Add(5 * time.Second); stuckUser.Load() < limit && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	// Up to the limit, and past it one frame for each session.
	const frame = 16000 + queueOverhead
	if n := stuckUser.Load(); n < limit-frame || n > limit+20*frame {
		t.Fatalf("the stuck user holds %d KiB, limit %d KiB", n>>10, limit>>10)
	}
	// Others may have filled the rest.
	queuedBytes.Add(int64(TotalBuffer))
	defer queuedBytes.Add(int64(-TotalBuffer))

	for name, user := range map[string]*atomic.Int64{"another user": &otherUser, "the stuck user": &stuckUser, "no user": nil} {
		got := make(chan int64, 1)
		c, _ := rawServer(t, func(s *Stream) {
			n, _ := io.Copy(io.Discard, io.LimitReader(s, 100*16000))
			got <- n
			s.Close()
		}, user, limit)
		go upload(c, 100)
		select {
		case <-got:
		case <-time.After(5 * time.Second):
			t.Errorf("%s: an upload that is read stopped", name)
		}
	}
	// Within the share a session may also hold several frames unread.
	c, s := rawServer(t, stuck, &otherUser, limit)
	go upload(c, 3)
	for deadline := time.Now().Add(5 * time.Second); s.queued.Load() < 3*frame; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("another user's session holds %d bytes, want its %d", s.queued.Load(), 3*frame)
		}
	}
}

// What a session counted is given back when it ends.
func TestUserQueueGivenBack(t *testing.T) {
	var user atomic.Int64
	streams := make(chan *Stream, 1)
	c, _ := rawServer(t, func(s *Stream) { streams <- s }, &user, 1<<20)
	c.Write(rawFrame(cmdSYN, 1, nil))
	c.Write(rawFrame(cmdPSH, 1, make([]byte, 1000)))
	s := accept(t, streams)
	for deadline := time.Now().Add(5 * time.Second); user.Load() != 1000+queueOverhead; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("counted %d", user.Load())
		}
	}
	if s.Close(); user.Load() != 0 {
		t.Fatalf("%d left after closing", user.Load())
	}
}

// A client that stops reading for longer than a control frame may take keeps
// its session when another stream is opened meanwhile, and that stream's
// SYNACK still comes before its data.
func TestPausedClientKeepsSession(t *testing.T) {
	old := controlTimeout
	controlTimeout = 200 * time.Millisecond
	t.Cleanup(func() { controlTimeout = old })
	const size = 32 << 20 // more than the sockets take
	c, server := rawServer(t, func(s *Stream) {
		s.HandshakeSuccess()
		if s.id == 1 {
			for sent := 0; sent < size; sent += 32 << 10 {
				b := buf.NewSize(headerOverHeadSize + 32<<10)
				b.Resize(headerOverHeadSize, 0)
				b.Extend(32 << 10)
				if s.WriteBuffer(b) != nil {
					return
				}
			}
		} else {
			s.Write([]byte("second"))
		}
		s.Close()
	}, nil, 0)
	c.Write(rawFrame(cmdSYN, 1, nil))
	time.Sleep(300 * time.Millisecond) // stream 1 fills the sockets
	c.Write(rawFrame(cmdSYN, 2, nil))
	time.Sleep(5 * controlTimeout)
	if server.IsClosed() {
		t.Fatal("the session ended while the client paused")
	}
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	var one int
	var order string
	for ended := 0; ended < 2; {
		var hdr rawHeader
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			t.Fatalf("after %d MiB, stream 2 %q: %v", one>>20, order, err)
		}
		data := make([]byte, hdr.Length())
		if _, err := io.ReadFull(c, data); err != nil {
			t.Fatal(err)
		}
		switch {
		case hdr.Cmd() == cmdFIN:
			ended++
		case hdr.StreamID() == 1 && hdr.Cmd() == cmdPSH:
			one += len(data)
		case hdr.StreamID() == 2 && hdr.Cmd() == cmdSYNACK:
			order += "ack "
		case hdr.StreamID() == 2 && hdr.Cmd() == cmdPSH:
			order += string(data)
		}
	}
	if one != size || order != "ack second" {
		t.Fatalf("stream 1 gave %d bytes of %d, stream 2 %q", one, size, order)
	}
}

// A client that asks for answers and never reads them is cut off.
func TestControlBacklogBounded(t *testing.T) {
	c, server := rawServer(t, func(s *Stream) {
		for {
			if _, err := s.Write(make([]byte, 64<<10)); err != nil {
				return
			}
		}
	}, nil, 0)
	c.Write(rawFrame(cmdSYN, 1, nil))
	time.Sleep(300 * time.Millisecond)
	go func() {
		request := rawFrame(cmdHeartRequest, 0, nil)
		for {
			if _, err := c.Write(request); err != nil {
				return
			}
		}
	}()
	select {
	case <-server.die:
	case <-time.After(10 * time.Second):
		server.controlLock.Lock()
		defer server.controlLock.Unlock()
		t.Fatalf("still open with %d bytes of control frames waiting", len(server.control))
	}
}
