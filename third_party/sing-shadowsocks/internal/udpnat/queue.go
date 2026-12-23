package udpnat

import (
	"math/bits"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common/buf"
)

const (
	// serviceMemory bounds what the unread packets of all sessions of a
	// service may take together: sessions cost a client nothing, and
	// thousands of them could be stuck at once.
	serviceMemory = 32 << 20
	// A session may hold up to 1/queueShare of what is still free of it: a
	// lone burst of 1200-byte packets gets about 1700 places, and the more
	// sessions are stuck, the less each further one can take from the rest.
	queueShare = 8
	// queueAlways packets may wait in any session even with nothing free, so
	// stuck sessions do not silence the others.
	queueAlways = 4
	// queuePacketOverhead is what a packet takes besides its buffer.
	queuePacketOverhead = 128
)

// queue holds the packets a session has received and not read yet. A packet
// that has to wait behind another is moved to a buffer of its own size: they
// are received into 16 KiB each.
type queue struct {
	service  *atomic.Int64 // what all queues of the service hold
	mu       sync.Mutex
	items    []packet
	head     int // items before it have been read
	memory   int
	closed   bool
	readable chan struct{} // holds a token while packets may be waiting
}

func newQueue(service *atomic.Int64) queue {
	return queue{service: service, readable: make(chan struct{}, 1)}
}

func packetMemory(b *buf.Buffer) int { return b.RawCap() + queuePacketOverhead }

// push takes the packet. It never blocks: one that does not fit is dropped.
func (q *queue) push(p packet) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		p.data.Release()
		return
	}
	waiting := len(q.items) - q.head
	if waiting > 0 {
		p.data = compact(p.data)
	}
	n := packetMemory(p.data)
	free := serviceMemory - q.service.Load()
	if waiting >= queueAlways && int64(q.memory+n) > free/queueShare {
		p.data.Release()
		return
	}
	q.service.Add(int64(n))
	// Reuse the places already read, once they are half of them: moving the
	// rest down then costs no more per packet than growing would.
	if len(q.items) == cap(q.items) && q.head > len(q.items)/2 {
		kept := copy(q.items, q.items[q.head:])
		for i := kept; i < len(q.items); i++ {
			q.items[i] = packet{}
		}
		q.items, q.head = q.items[:kept], 0
	}
	q.items = append(q.items, p)
	q.memory += n
	q.signal()
}

// pop returns the oldest packet, if there is one.
func (q *queue) pop() (packet, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.head == len(q.items) {
		return packet{}, false
	}
	p := q.items[q.head]
	q.items[q.head] = packet{}
	q.head++
	n := packetMemory(p.data)
	q.memory -= n
	q.service.Add(int64(-n))
	if q.head < len(q.items) {
		q.signal()
	} else if q.head = 0; cap(q.items) > 64 {
		q.items = nil // an idle session does not keep a burst's space
	} else {
		q.items = q.items[:0]
	}
	return p, true
}

// close releases what is waiting and everything pushed later.
func (q *queue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	for _, p := range q.items[q.head:] {
		p.data.Release()
	}
	q.service.Add(int64(-q.memory))
	q.items, q.head, q.memory = nil, 0, 0
}

func (q *queue) signal() {
	select {
	case q.readable <- struct{}{}:
	default:
	}
}

// compact moves a packet out of a buffer much larger than it.
func compact(b *buf.Buffer) *buf.Buffer {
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
