package vmess

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// What a mux session has read for a sub-stream but its reader has not taken
// yet is kept up to these limits: per sub-stream, per session and for the
// whole process (and per user, see UploadQueuer). Past them a TCP sub-stream
// makes the session wait, as every frame did before (mux.cool has no flow
// control), and a UDP packet is dropped, as datagrams may be.
var (
	MuxStreamBuffer  = 64 << 10
	MuxSessionBuffer = 256 << 10
	MuxTotalBuffer   = 32 << 20
	// MuxUserShare is what one user's sessions may always hold, however much
	// the others do: without it, uploads one user left stuck filled
	// MuxTotalBuffer and stopped everyone's.
	MuxUserShare = 1 << 20
)

// UploadQueuer is what a Handler implements to limit what one user's sessions
// may hold: it returns the counter they share and its limit, or a nil counter
// for none.
type UploadQueuer interface {
	UploadQueue(ctx context.Context) (queued *atomic.Int64, limit int64)
}

// muxItemOverhead is what a queued frame takes besides its data: the smallest
// pooled buffer is 64 bytes, and the Buffer and muxItem come on top. It counts
// towards the limits, or one-byte frames would hold far more than they allow.
const muxItemOverhead = 192

// muxQueued is the unread data of every sub-stream in the process.
var muxQueued atomic.Int64

type muxItem struct {
	buffer      *buf.Buffer
	destination M.Socksaddr
}

// muxQueue hands what the session read for one sub-stream to its reader:
// whole buffers, in order, without copying.
type muxQueue struct {
	session  *serverSession
	mu       sync.Mutex
	items    []muxItem
	queued   int
	closed   bool
	err      error         // why nothing more comes; nil means io.EOF
	readable chan struct{} // an item arrived or the queue ended
	space    chan struct{} // the reader took data, or the queue ended
	readWait N.ReadWaitOptions
}

func newMuxQueue(session *serverSession) *muxQueue {
	return &muxQueue{session: session, readable: make(chan struct{}, 1), space: make(chan struct{}, 1)}
}

func signalMux(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// muxFits reports whether n more bytes may be queued where have are: always
// when nothing is, so a full frame can never wait forever.
func muxFits(have int64, n int, limit int) bool {
	return have == 0 || have+int64(n) <= int64(limit)
}

// hasRoom reports whether the session may queue n more bytes. One that has
// nothing queued always may, a frame at a time, whatever its user and the
// process hold: its own readers are keeping up.
func (c *serverSession) hasRoom(n int) bool {
	queued := c.queued.Load()
	if queued == 0 {
		return true
	}
	if !muxFits(queued, n, MuxSessionBuffer) {
		return false
	}
	if c.userQueued != nil {
		user := c.userQueued.Load() + int64(n)
		if user <= int64(MuxUserShare) {
			return true
		}
		if user > c.userLimit {
			return false
		}
	}
	return muxFits(muxQueued.Load(), n, MuxTotalBuffer)
}

// addQueued counts n more unread bytes of the session's sub-streams, or fewer.
func (c *serverSession) addQueued(n int) {
	c.queued.Add(int64(n))
	if c.userQueued != nil {
		c.userQueued.Add(int64(n))
	}
	muxQueued.Add(int64(n))
}

// push queues b. With wait it waits for room, the session reading nothing
// meanwhile; without, b is dropped when there is none.
func (q *muxQueue) push(b *buf.Buffer, destination M.Socksaddr, wait bool) {
	n := b.Len() + muxItemOverhead
	for {
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			b.Release()
			return
		}
		if muxFits(int64(q.queued), n, MuxStreamBuffer) && q.session.hasRoom(n) {
			q.items = append(q.items, muxItem{b, destination})
			q.queued += n
			q.session.addQueued(n)
			q.mu.Unlock()
			signalMux(q.readable)
			return
		}
		q.mu.Unlock()
		if !wait {
			b.Release()
			return
		}
		select {
		case <-q.space:
		case <-q.session.space:
		case <-q.session.ctx.Done():
			b.Release()
			return
		case <-time.After(10 * time.Millisecond): // other sessions free the shared room
		}
	}
}

// taken accounts for n queued bytes the reader took (muxItemOverhead included
// with a frame's last ones), with q.mu held.
func (q *muxQueue) taken(n int) {
	q.queued -= n
	q.session.addQueued(-n)
	signalMux(q.space)
	signalMux(q.session.space)
}

// next waits for an item and returns with q.mu held, or returns why there
// is none.
func (q *muxQueue) next() error {
	for {
		q.mu.Lock()
		if len(q.items) > 0 {
			return nil
		}
		closed, err := q.closed, q.err
		q.mu.Unlock()
		if closed {
			if err == nil {
				err = io.EOF
			}
			return err
		}
		<-q.readable
	}
}

// read copies from the head of the queue (TCP).
func (q *muxQueue) read(p []byte) (int, error) {
	if err := q.next(); err != nil {
		return 0, err
	}
	head := q.items[0].buffer
	n, _ := head.Read(p)
	took := n
	if head.IsEmpty() {
		head.Release()
		q.items[0] = muxItem{}
		q.items = q.items[1:]
		took += muxItemOverhead
	}
	q.taken(took)
	q.mu.Unlock()
	return n, nil
}

// pop takes the head item whole.
func (q *muxQueue) pop() (muxItem, error) {
	if err := q.next(); err != nil {
		return muxItem{}, err
	}
	item := q.items[0]
	q.items[0] = muxItem{}
	q.items = q.items[1:]
	q.taken(item.buffer.Len() + muxItemOverhead)
	q.mu.Unlock()
	return item, nil
}

// end marks that nothing more will be queued; what was is still read.
func (q *muxQueue) end(err error) {
	q.mu.Lock()
	if !q.closed {
		q.closed, q.err = true, err
	}
	q.mu.Unlock()
	signalMux(q.readable)
	signalMux(q.space)
}

// discard drops what is queued: the reader is gone.
func (q *muxQueue) discard() {
	q.mu.Lock()
	for _, item := range q.items {
		item.buffer.Release()
	}
	q.items = nil
	q.taken(q.queued)
	q.mu.Unlock()
}
