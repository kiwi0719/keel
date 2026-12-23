//go:build ss

package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"runtime/debug"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func init() {
	protocols["ss2022"] = newSSInbound
}

// ssInbound serves Shadowsocks 2022 with one key per user (EIH), over TCP and
// native UDP. Clients use "<server password>:<user key>" as their password.
type ssInbound struct {
	listener net.Listener
	udpConn  *net.UDPConn
	service  *shadowaead_2022.MultiService[string]
}

func newSSInbound(config InboundConfig, h *handler) (inbound, error) {
	method := config.Method
	if method == "" {
		method = "2022-blake3-aes-128-gcm"
	}
	service, err := shadowaead_2022.NewMultiServiceWithPassword[string](method, config.Password, int64(udpTimeout.Seconds()), ssHandler{h}, time.Now)
	if err != nil {
		return nil, err
	}
	in := &ssInbound{service: service}
	if config.Network != "udp" {
		if in.listener, err = net.Listen("tcp", config.Listen); err != nil {
			return nil, err
		}
		go acceptLoop(in.listener, in.serve)
	}
	if config.Network != "tcp" {
		addr, err := net.ResolveUDPAddr("udp", config.Listen)
		if err == nil {
			in.udpConn, err = net.ListenUDP("udp", addr)
		}
		if err != nil {
			in.close()
			return nil, err
		}
		setReadBuffer(in.udpConn, udpListenBuffer)
		go in.loopUDP()
	}
	return in, nil
}

func (in *ssInbound) serve(conn net.Conn) {
	defer recoverConn("ss2022", conn)
	source := M.SocksaddrFromNet(conn.RemoteAddr()).Unwrap()
	ctx := withHandshakeDeadline(context.Background(), conn)
	if err := in.service.NewConnection(ctx, conn, M.Metadata{Source: source}); err != nil {
		// Whatever was wrong (too short, unknown key, replayed salt), take
		// what the client sends until it gives up or the handshake deadline
		// passes, then close: closing at once, and how, would tell a prober
		// how many bytes the server wanted and that it is Shadowsocks.
		io.Copy(io.Discard, conn)
		conn.Close()
		if verbose {
			log.Print("ss2022: connection from ", source, ": ", err)
		}
	}
}

// loopUDP receives for every UDP session until the port is closed. As in
// acceptLoop, other errors are waited out: returning would leave the port
// bound but dead.
func (in *ssInbound) loopUDP() {
	replies := newUDPReplies(in.udpConn)
	var wait time.Duration
	for {
		// The service keeps the buffer, so each packet gets a new one.
		buffer := buf.NewPacket()
		n, addr, reply, err := replies.read(buffer.FreeBytes())
		if err != nil {
			buffer.Release()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			wait = min(max(wait*2, 5*time.Millisecond), time.Second)
			if wait == time.Second {
				log.Print("ss2022: udp: ", err)
			}
			time.Sleep(wait)
			continue
		}
		wait = 0
		buffer.Truncate(n)
		in.packet(reply, buffer, M.SocksaddrFromNetIP(addr).Unwrap())
	}
}

// packet handles one packet. A panic costs that packet: loopUDP has no
// connection to close, and everyone's UDP depends on it.
func (in *ssInbound) packet(reply *udpReply, buffer *buf.Buffer, source M.Socksaddr) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("ss2022: panic: %v\n%s", r, debug.Stack())
		}
	}()
	if err := in.service.NewPacket(context.Background(), reply, buffer, M.Metadata{Source: source}); err != nil && verbose {
		log.Print("ss2022: packet from ", source, ": ", err)
	}
}

func (in *ssInbound) updateUsers(users []UserConfig) error {
	var names, keys []string
	for _, u := range users {
		if u.SSKey != "" {
			names = append(names, u.Name)
			keys = append(keys, u.SSKey)
		}
	}
	return in.service.UpdateUsersWithPasswords(names, keys)
}

func (in *ssInbound) close() error {
	if in.listener != nil {
		in.listener.Close()
	}
	if in.udpConn != nil {
		in.udpConn.Close()
	}
	return nil
}

// ssHandler adapts the shared handler to sing-shadowsocks' older interface.
type ssHandler struct{ *handler }

//nolint:staticcheck
func (h ssHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	h.NewConnectionEx(ctx, conn, metadata.Source, metadata.Destination, nil)
	return nil
}

//nolint:staticcheck
func (h ssHandler) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata M.Metadata) error {
	h.NewPacketConnectionEx(ctx, conn, metadata.Source, metadata.Destination, nil)
	return nil
}

func (h ssHandler) NewError(ctx context.Context, err error) {
	if verbose {
		log.Print("ss2022: ", err)
	}
}
