package vless

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/gofrs/uuid/v5"
)

// slowFirstWrite holds up the connection's first write.
type slowFirstWrite struct {
	net.Conn
	once sync.Once
}

func (c *slowFirstWrite) Write(b []byte) (int, error) {
	var first bool
	c.once.Do(func() { first = true })
	if first {
		time.Sleep(50 * time.Millisecond)
	}
	return c.Conn.Write(b)
}

type answerHandler struct{ start chan struct{} }

func (h answerHandler) NewConnectionEx(_ context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	<-h.start
	headroom := N.CalculateFrontHeadroom(conn)
	b := buf.NewSize(headroom + 5)
	b.Resize(headroom, 0)
	b.WriteString("hello")
	conn.(N.ExtendedWriter).WriteBuffer(b)
}

func (answerHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

// Sub-streams answering at once: the VLESS response header still comes first,
// and once.
func TestMuxResponseHeaderFirst(t *testing.T) {
	const streams = 8
	id := uuid.Must(uuid.NewV4())
	h := answerHandler{make(chan struct{})}
	service := NewService[string](logger.NOP(), h)
	service.UpdateUsers([]string{"u"}, []string{id.String()}, []string{""})
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go service.NewConnection(context.Background(), &slowFirstWrite{Conn: server}, M.Socksaddr{}, nil)

	request := append([]byte{Version}, id.Bytes()...)
	client.Write(append(request, 0, vmess.CommandMux))
	for i := byte(1); i <= streams; i++ {
		// length, id, new, no data, TCP, port, IPv4
		client.Write([]byte{0, 12, 0, i, vmess.StatusNew, 0, vmess.NetworkTCP, 1, 187, 1, 1, 2, 3, 4})
	}
	time.Sleep(20 * time.Millisecond)
	close(h.start)
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 2+streams*(8+5))
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatal(err)
	}
	if got[0] != Version || got[1] != 0 {
		t.Fatalf("starts with % x", got[:10])
	}
	seen := make(map[byte]bool)
	for rest := got[2:]; len(rest) > 0; rest = rest[13:] {
		if rest[0] != 0 || rest[1] != 4 || string(rest[8:13]) != "hello" || seen[rest[3]] {
			t.Fatalf("frame % x", rest[:13])
		}
		seen[rest[3]] = true
	}
}
