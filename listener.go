package main

import (
	"net"
	"net/netip"
	"sync"
)

// perAddressListener caps concurrent connections from one address so a single
// source cannot hold every file descriptor. It does not stop a distributed flood.
type perAddressListener struct {
	net.Listener
	limit int

	mu     sync.Mutex
	counts map[netip.Addr]int
}

func limitPerAddress(listener net.Listener, limit int) net.Listener {
	if limit <= 0 {
		return listener
	}
	return &perAddressListener{Listener: listener, limit: limit, counts: make(map[netip.Addr]int)}
}

func (l *perAddressListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		// An unparseable peer shares the zero address and so one allowance.
		var address netip.Addr
		if peer, err := netip.ParseAddrPort(conn.RemoteAddr().String()); err == nil {
			address = peer.Addr().Unmap().WithZone("")
		}
		l.mu.Lock()
		admitted := l.counts[address] < l.limit
		if admitted {
			l.counts[address]++
		}
		l.mu.Unlock()
		if !admitted {
			conn.Close()
			continue
		}
		return &countedConn{Conn: conn, release: sync.OnceFunc(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.counts[address]--; l.counts[address] == 0 {
				delete(l.counts, address)
			}
		})}, nil
	}
}

type countedConn struct {
	net.Conn
	release func()
}

func (c *countedConn) Close() error {
	c.release()
	return c.Conn.Close()
}
