package main

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func numberedPacket(i, size int) udpPacket {
	b := buf.NewPacket()
	binary.BigEndian.PutUint32(b.Extend(size), uint32(i))
	return udpPacket{buffer: b}
}

func TestUDPQueueHoldsABurstInOrder(t *testing.T) {
	var b udpBacklog
	q := newUDPQueue(&b)
	next, want := 0, 0
	for range 3 {
		for range 450 {
			q.push(numberedPacket(next, 1200))
			next++
		}
		for range 450 {
			p, ok := q.pop()
			if !ok || p.buffer.Len() != 1200 || int(binary.BigEndian.Uint32(p.buffer.Bytes())) != want {
				t.Fatalf("packet %d is missing or out of order", want)
			}
			p.buffer.Release()
			want++
		}
	}
	if q.memory != 0 || q.items != nil || b.held.Load() != 0 {
		t.Fatalf("an empty queue holds %d bytes, %d places; %d counted", q.memory, cap(q.items), b.held.Load())
	}
}

// A user's stuck sessions share one bound; another session still gets a few
// packets through, and closing them gives everything back.
func TestUserBacklogIsBounded(t *testing.T) {
	for _, shared := range []bool{false, true} {
		var b udpBacklog
		b.shared.Store(shared)
		limit := int64(maxUserBacklog)
		if shared {
			limit = maxSharedBacklog
		}
		queues := make([]*udpQueue, 300)
		for i := range queues {
			queues[i] = newUDPQueue(&b)
			queues[i].stuck = true // do not wait for a client
			for j := range 600 {
				queues[i].push(numberedPacket(j, 1200))
			}
		}
		most := limit + int64(len(queues)*(16<<10+udpBacklogAlways*(2<<10+udpPacketOverhead)))
		if held := b.held.Load(); held < limit*9/10 || held > most {
			t.Errorf("shared=%v: %d bytes held, limit %d, at most %d", shared, held, limit, most)
		}
		if got := len(queues[299].items); got != udpBacklogAlways {
			t.Errorf("shared=%v: a session past the limit holds %d packets, want %d", shared, got, udpBacklogAlways)
		}
		for _, q := range queues {
			q.close()
			q.push(numberedPacket(0, 100))
		}
		if held := b.held.Load(); held != 0 {
			t.Errorf("shared=%v: %d bytes counted after closing", shared, held)
		}
	}
}

// A full queue waits for a client that is taking packets, so nothing is lost,
// and drops for one that is not, without waiting again for each packet.
func TestUDPQueueWaitsOnlyForALiveClient(t *testing.T) {
	var b udpBacklog
	q := newUDPQueue(&b)
	const packets = 2000 // four times what fits
	taken := make(chan int)
	go func() {
		n := 0
		for n < packets {
			if p, ok := q.pop(); ok {
				p.buffer.Release()
				if n++; n%100 == 0 {
					time.Sleep(time.Millisecond)
				}
				continue
			}
			<-q.readable
		}
		taken <- n
	}()
	for i := range packets {
		q.push(numberedPacket(i, 1200))
	}
	select {
	case <-taken:
	case <-time.After(5 * time.Second):
		t.Fatal("packets were lost although the client was taking them")
	}
	start := time.Now()
	for i := range packets {
		q.push(numberedPacket(i, 1200))
	}
	if d := time.Since(start); d < udpBacklogWait || d > 5*udpBacklogWait {
		t.Fatalf("filling a stuck client's queue took %v, want one wait of %v", d, udpBacklogWait)
	}
	q.close()
	if held := b.held.Load(); held != 0 {
		t.Fatalf("%d bytes counted after closing", held)
	}
}

// Packets waiting for an outbound to open count too, and are given back
// whether it opens or not.
func TestPendingPacketsCountTowardsTheBacklog(t *testing.T) {
	for _, fails := range []bool{false, true} {
		slow := &slowOutbound{release: make(chan struct{}), remote: newRecordingRemote()}
		if fails {
			slow.err = context.DeadlineExceeded
		}
		r := &router{final: []string{"slow"}, outbound: map[string]outbound{"slow": slow}, allowPrivate: true}
		var b udpBacklog
		u := newUDPRoutes(withBacklog(context.Background(), &b), r, "u", "first", newRecordingRemote())
		for range 5 {
			u.WritePacket(packet("x"), M.ParseSocksaddr("192.0.2.9:53"))
		}
		if want := int64(5 * (64 + udpPacketOverhead)); b.held.Load() != want {
			t.Fatalf("%d bytes counted for 5 waiting packets, want %d", b.held.Load(), want)
		}
		close(slow.release)
		deadline := time.Now().Add(2 * time.Second)
		for b.held.Load() != 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if held := b.held.Load(); held != 0 {
			t.Fatalf("fails=%v: %d bytes still counted", fails, held)
		}
		u.Close()
	}
}
