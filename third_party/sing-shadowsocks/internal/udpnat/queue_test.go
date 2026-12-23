package udpnat

import (
	"encoding/binary"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing/common/buf"
)

func numbered(i, size int) packet {
	b := buf.NewPacket()
	binary.BigEndian.PutUint32(b.Extend(size), uint32(i))
	return packet{data: b}
}

// A burst waits whole and in order while the reader is not running.
func TestQueueHoldsABurst(t *testing.T) {
	var service atomic.Int64
	q := newQueue(&service)
	next, want := 0, 0
	for round := 0; round < 3; round++ { // again after the queue ran empty
		for i := 0; i < 1500; i++ {
			q.push(numbered(next, 1200))
			next++
		}
		for i := 0; i < 1500; i++ {
			p, ok := q.pop()
			if !ok {
				t.Fatalf("packet %d was dropped", want)
			}
			if got := int(binary.BigEndian.Uint32(p.data.Bytes())); got != want || p.data.Len() != 1200 {
				t.Fatalf("got packet %d (%d bytes), want %d", got, p.data.Len(), want)
			}
			p.data.Release()
			want++
		}
	}
	if q.memory != 0 || q.items != nil {
		t.Fatalf("an empty queue holds %d bytes and %d places", q.memory, cap(q.items))
	}
}

func TestQueueStaysBounded(t *testing.T) {
	for _, size := range []int{4, 1200, 9000, 16000} {
		var service atomic.Int64
		q := newQueue(&service)
		for i := 0; i < 20000; i++ {
			q.push(numbered(i, size))
		}
		held := 0
		for _, p := range q.items[q.head:] {
			held += packetMemory(p.data)
		}
		// Alone it settles where its share of the rest equals what it holds.
		const most = serviceMemory / (queueShare + 1)
		if held != q.memory || int64(held) != service.Load() || held > most || held < most*9/10 {
			t.Errorf("%d-byte packets: %d bytes held, %d counted, limit %d", size, held, q.memory, most)
		}
		// Reading makes room; a reader that keeps up never lets it grow.
		for i := 0; i < 5000; i++ {
			if p, ok := q.pop(); ok {
				p.data.Release()
			}
			q.push(numbered(i, size))
		}
		if cap(q.items) > 4*most/(64+queuePacketOverhead) {
			t.Errorf("%d-byte packets: %d places", size, cap(q.items))
		}
		q.close()
		q.push(numbered(0, size))
		if _, ok := q.pop(); ok || q.memory != 0 || service.Load() != 0 {
			t.Errorf("%d-byte packets: a closed queue kept a packet", size)
		}
	}
}

// Many stuck sessions share one bound, and it does not silence the others.
func TestQueuesShareABound(t *testing.T) {
	var service atomic.Int64
	queues := make([]queue, 500)
	for i := range queues {
		queues[i] = newQueue(&service)
		for j := 0; j < 600; j++ {
			queues[i].push(numbered(j, 1200))
		}
	}
	most := int64(serviceMemory + len(queues)*queueAlways*(16<<10+queuePacketOverhead))
	if held := service.Load(); held > most {
		t.Fatalf("%d sessions hold %d bytes, at most %d", len(queues), held, most)
	}
	if got := len(queues[499].items); got < queueAlways {
		t.Fatalf("a session under the full bound holds %d packets, want %d", got, queueAlways)
	}
	for i := range queues {
		queues[i].close()
	}
	if held := service.Load(); held != 0 {
		t.Fatalf("%d bytes still counted after every session closed", held)
	}
}

// A few stuck sessions leave the next one room for an ordinary burst.
func TestStuckSessionsLeaveRoom(t *testing.T) {
	var service atomic.Int64
	fill := func(packets int) int {
		q := newQueue(&service)
		for j := 0; j < packets; j++ {
			q.push(numbered(j, 1200))
		}
		return len(q.items)
	}
	for i := 0; i < 10; i++ {
		fill(5000)
	}
	if got := fill(400); got != 400 {
		t.Fatalf("after 10 stuck sessions a burst of 400 packets got %d places", got)
	}
}
