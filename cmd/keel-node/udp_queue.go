package main

import (
	"context"
	"math/bits"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
)

// Replies a client has not taken yet wait here, up to these limits: per
// session, and per user over all sessions. Without the second, a user whose
// client stopped reading held about 1 MB in each of up to maxUserConns
// sessions. Past them packets are dropped, as datagrams may be.
const (
	udpSessionBacklog = 1 << 20
	maxUserBacklog    = 16 << 20
	// udpBacklogAlways packets may wait in a session whatever the user's
	// other sessions hold, so stuck ones do not silence the rest.
	udpBacklogAlways = 4
	// udpPacketOverhead is what a packet takes besides its buffer.
	udpPacketOverhead = 128
	// udpBacklogWait is how long a full session's client gets to take a
	// packet before it counts as stuck.
	udpBacklogWait = 100 * time.Millisecond
)

// maxSharedBacklog is maxUserBacklog for a shared user (a whole entry);
// setSharedConns fits it to the machine.
var maxSharedBacklog int64 = 64 << 20

// udpBacklog counts what one user's UDP sessions hold.
type udpBacklog struct {
	held   atomic.Int64
	shared atomic.Bool
}

// take counts n more bytes, unless that passes the limit and always is false.
func (b *udpBacklog) take(n int, always bool) bool {
	limit := int64(maxUserBacklog)
	if b.shared.Load() {
		limit = maxSharedBacklog
	}
	if b.held.Add(int64(n)) > limit && !always {
		b.held.Add(int64(-n))
		return false
	}
	return true
}

func (b *udpBacklog) give(n int) { b.held.Add(int64(-n)) }

type backlogKey struct{}

// withBacklog has the UDP sessions started with the context count towards b.
func withBacklog(ctx context.Context, b *udpBacklog) context.Context {
	return context.WithValue(ctx, backlogKey{}, b)
}

func backlogOf(ctx context.Context) *udpBacklog {
	if b, ok := ctx.Value(backlogKey{}).(*udpBacklog); ok {
		return b
	}
	return new(udpBacklog)
}

func packetMemory(b *buf.Buffer) int { return b.RawCap() + udpPacketOverhead }

// udpQueue holds one session's replies in order. A packet that has to wait
// behind another is moved to a buffer of its own size: they are received into
// 16 KiB each.
type udpQueue struct {
	backlog  *udpBacklog
	mu       sync.Mutex
	items    []udpPacket
	head     int // items before it have been taken
	memory   int
	closed   bool
	stuck    bool          // the client took nothing for udpBacklogWait
	readable chan struct{} // holds a token while packets may be waiting
	space    chan struct{} // holds a token after a packet was taken
}

func newUDPQueue(b *udpBacklog) *udpQueue {
	return &udpQueue{backlog: b, readable: make(chan struct{}, 1), space: make(chan struct{}, 1)}
}

// push takes the packet, or drops it when there is no room. While the client
// is taking packets it waits for room first, which leaves the rest of a burst
// in the socket's receive buffer. For a stuck client it does not: the socket
// keeps being read, or the kernel would hold another megabyte or two for it.
func (q *udpQueue) push(p udpPacket) {
	for !q.add(&p) {
		timer := time.NewTimer(udpBacklogWait)
		select {
		case <-q.space:
			timer.Stop()
		case <-timer.C:
			q.mu.Lock()
			q.stuck = true
			q.mu.Unlock()
		}
	}
}

// add queues or drops the packet; false asks to try again once the client
// has taken one.
func (q *udpQueue) add(p *udpPacket) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		p.buffer.Release()
		return true
	}
	waiting := len(q.items) - q.head
	if waiting > 0 {
		p.buffer = compactPacket(p.buffer)
	}
	n := packetMemory(p.buffer)
	if q.memory+n > udpSessionBacklog || !q.backlog.take(n, waiting < udpBacklogAlways) {
		if q.stuck {
			p.buffer.Release()
		}
		return q.stuck
	}
	// Reuse the places already read, once they are half of them: moving the
	// rest down then costs no more per packet than growing would.
	if len(q.items) == cap(q.items) && q.head > len(q.items)/2 {
		kept := copy(q.items, q.items[q.head:])
		clear(q.items[kept:])
		q.items, q.head = q.items[:kept], 0
	}
	q.items = append(q.items, *p)
	q.memory += n
	notify(q.readable)
	return true
}

// pop returns the oldest packet, if there is one.
func (q *udpQueue) pop() (udpPacket, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.head == len(q.items) {
		return udpPacket{}, false
	}
	p := q.items[q.head]
	q.items[q.head] = udpPacket{}
	q.head++
	n := packetMemory(p.buffer)
	q.memory -= n
	q.backlog.give(n)
	q.stuck = false
	notify(q.space)
	switch {
	case q.head < len(q.items):
		notify(q.readable)
	case cap(q.items) > 64: // an idle session does not keep a burst's space
		q.items, q.head = nil, 0
	default:
		q.items, q.head = q.items[:0], 0
	}
	return p, true
}

// close releases what is waiting and everything pushed later.
func (q *udpQueue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	for _, p := range q.items[q.head:] {
		p.buffer.Release()
	}
	q.backlog.give(q.memory)
	q.items, q.head, q.memory = nil, 0, 0
	notify(q.space)
}

func notify(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// compactPacket moves a packet out of a buffer much larger than it.
func compactPacket(b *buf.Buffer) *buf.Buffer {
	size := 64
	if b.Len() > size {
		size = 1 << bits.Len(uint(b.Len()-1)) // the pool's sizes are powers of two
	}
	if size >= b.RawCap() {
		return b
	}
	small := buf.NewSize(size)
	small.Write(b.Bytes())
	b.Release()
	return small
}
