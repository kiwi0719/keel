package main

import (
	"io"
	"log"
	"slices"
	"sync"

	M "github.com/sagernet/sing/common/metadata"
)

// When a reload sends a destination somewhere else, traffic already flowing
// to it follows: a TCP connection cannot change its outbound, so it is closed
// and the client dials again; a UDP session picks an outbound per packet
// anyway and asks the newest router. Everything the change does not touch
// keeps running, and so does what a dead outbound's fallback carries.

// relays is every TCP connection being relayed, shared by a router and the
// ones that replace it.
type relays struct {
	mu    sync.Mutex
	conns map[*relayed]struct{}
}

type relayed struct {
	conn        io.Closer // the client's side
	destination M.Socksaddr
	route       []string // the outbounds the rules gave it, in fallback order
	tag         string   // the one it uses
}

func (l *relays) add(c *relayed) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conns == nil {
		l.conns = make(map[*relayed]struct{})
	}
	l.conns[c] = struct{}{}
}

func (l *relays) remove(c *relayed) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.conns, c)
}

// latest is the router now in use: r, or what replaced it.
func (r *router) latest() *router {
	for next := r.next.Load(); next != nil; next = r.next.Load() {
		r = next
	}
	return r
}

// replacedBy makes next the router of everything r relays.
func (r *router) replacedBy(next *router) {
	// Before looking at the connections: one that registers later sees it.
	r.next.Store(next)
	if r.sameRoutes(next) || next.relays == nil {
		return
	}
	var moved []*relayed
	next.relays.mu.Lock()
	for c := range next.relays.conns {
		if next.moves(c) {
			moved = append(moved, c)
		}
	}
	next.relays.mu.Unlock()
	for _, c := range moved {
		go c.conn.Close() // which can wait for a client that does not read
	}
	if len(moved) > 0 {
		log.Print("routes changed: closed ", len(moved), " connections that now leave elsewhere")
	}
}

// moves reports whether r sends c's destination to another outbound because
// its rules differ, not because an outbound died or came back.
func (r *router) moves(c *relayed) bool {
	_, route := r.route(c.destination)
	return !slices.Equal(route, c.route) && r.firstAlive(route) != c.tag
}

func (r *router) sameRoutes(other *router) bool {
	return slices.Equal(r.final, other.final) && slices.EqualFunc(r.rules, other.rules, func(a, b routeRule) bool {
		return a.list == b.list && slices.Equal(a.outbound, b.outbound) // reloads keep unchanged lists
	})
}

// track registers conn as relayed to destination, and returns the router to
// use, the outbound's tag, a label for logs, and what ends the registration.
func (r *router) track(conn io.Closer, destination M.Socksaddr) (now *router, tag, label string, done func()) {
	for {
		r = r.latest()
		name, route := r.route(destination)
		tag = r.firstAlive(route)
		if label = tag; name != "" {
			label = name + "->" + tag
		}
		if r.relays == nil {
			return r, tag, label, func() {}
		}
		c := &relayed{conn: conn, destination: destination, route: route, tag: tag}
		r.relays.add(c)
		if r.next.Load() == nil {
			return r, tag, label, func() { r.relays.remove(c) }
		}
		r.relays.remove(c) // replaced meanwhile: its scan may have missed c
	}
}
