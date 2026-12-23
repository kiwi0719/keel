package vmess

import (
	"bytes"
	"io"
	"net"
	"runtime/debug"
	"testing"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func TestXUDPConnReadsFrames(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	target := M.ParseSocksaddr("1.1.1.1:53")
	conn := NewXUDPConn(client, target)
	other := M.ParseSocksaddr("8.8.8.8:53")
	go func() {
		server.Write(muxFrame(0, StatusKeep, OptionData, NetworkUDP, other, []byte("one")))
		server.Write(muxFrame(0, StatusKeepAlive, 0, 0, M.Socksaddr{}, nil))
		server.Write(muxFrame(0, StatusKeep, OptionData, 0, M.Socksaddr{}, []byte("two")))
		var many bytes.Buffer
		for i := 0; i < 100; i++ {
			many.Write(muxFrame(0, StatusKeep, OptionData, NetworkUDP, other, bytes.Repeat([]byte{byte(i)}, 1+i*13)))
		}
		server.Write(many.Bytes())
		server.Write(muxFrame(0, StatusEnd, 0, 0, M.Socksaddr{}, nil))
	}()
	read := func() ([]byte, M.Socksaddr, error) {
		buffer := buf.NewPacket()
		defer buffer.Release()
		from, err := conn.ReadPacket(buffer)
		return append([]byte(nil), buffer.Bytes()...), from, err
	}
	if data, from, err := read(); err != nil || string(data) != "one" || from != other {
		t.Fatalf("first packet %q from %v: %v", data, from, err)
	}
	if data, from, err := read(); err != nil || string(data) != "two" || from != target {
		t.Fatalf("second packet %q from %v: %v", data, from, err)
	}
	for i := 0; i < 100; i++ {
		data, from, err := read()
		if err != nil || !bytes.Equal(data, bytes.Repeat([]byte{byte(i)}, 1+i*13)) || from != other {
			t.Fatalf("packet %d: %d bytes from %v: %v", i, len(data), from, err)
		}
	}
	if _, _, err := read(); err != io.EOF {
		t.Fatalf("after the end: %v", err)
	}
}

// keepAlives is a connection sending keep-alive frames without end, but for
// one packet after n bytes of them.
type keepAlives struct {
	net.Conn
	n int
}

func (c *keepAlives) Read(p []byte) (int, error) {
	if c.n <= 0 {
		return copy(p, muxFrame(0, StatusKeep, OptionData, 0, M.Socksaddr{}, []byte("done"))), nil
	}
	frame := muxFrame(0, StatusKeepAlive, 0, 0, M.Socksaddr{}, nil)
	n := copy(p, bytes.Repeat(frame, len(p)/len(frame)))
	c.n -= n
	return n, nil
}

func TestXUDPFramesWithoutDataTakeNoStack(t *testing.T) {
	defer debug.SetMaxStack(debug.SetMaxStack(1 << 20)) // past it the process dies
	conn := NewXUDPConn(&keepAlives{n: 4 << 20}, muxTarget)
	buffer := buf.NewPacket()
	defer buffer.Release()
	if from, err := conn.ReadPacket(buffer); err != nil || string(buffer.Bytes()) != "done" || from != muxTarget {
		t.Fatalf("read %q from %v: %v", buffer.Bytes(), from, err)
	}
}
