package udpnat

import (
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ N.PacketReadWaiter = (*conn)(nil)

func (c *conn) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	c.readWaitOptions = options
	return false
}

func (c *conn) WaitReadPacket() (buffer *buf.Buffer, destination M.Socksaddr, err error) {
	p, err := c.next()
	if err != nil {
		return nil, M.Socksaddr{}, err
	}
	if !c.readWaitOptions.NeedHeadroom() {
		return p.data, p.destination, nil
	}
	defer p.data.Release()
	buffer = c.readWaitOptions.NewPacketBuffer()
	if _, err = buffer.Write(p.data.Bytes()); err != nil {
		buffer.Release()
		return nil, M.Socksaddr{}, err
	}
	c.readWaitOptions.PostReturn(buffer)
	return buffer, p.destination, nil
}
