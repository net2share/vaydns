package main

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// With few queries per second, neither the packets of uploads nor needless copies of them may wait in front of the wire for long. A
// new connection has to wait for them at each of its steps, and the copies take the place of new data.
func TestRequestBesideUploads(t *testing.T) {
	trustTestServers(t)
	for _, kind := range []string{"UDP", "DoT"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			var uploaded atomic.Int64
			serverAddr, pubkey := newServer(t, func(conn net.Conn) {
				first := make([]byte, 1)
				if io.ReadFull(conn, first); first[0] != 'u' {
					conn.Write(first)
					io.Copy(conn, conn)
					return
				}
				for data := make([]byte, 4096); ; {
					n, err := conn.Read(data)
					if uploaded.Add(int64(n)); err != nil {
						return
					}
				}
			})
			p := newPath(t, kind, serverAddr, pubkey)
			p.delay.Store(int64(50 * time.Millisecond))
			tunnel := p.newTunnel(t)
			const rps = 200
			tunnel.TunnelServer.RPS = rps
			for range 8 {
				go func() {
					conn, err := tunnel.Dial(t.Context())
					if err != nil {
						return
					}
					defer conn.Close()
					conn.Write([]byte("u"))
					for data := make([]byte, 32*1024); ; {
						if _, err := conn.Write(data); err != nil {
							return
						}
					}
				}()
			}
			waitFor(t, "the uploads", func() bool { return uploaded.Load() > 20_000 })
			before, queries, start := uploaded.Load(), p.queries.Load(), time.Now()
			for range 3 {
				conn := mustDial(t, tunnel)
				for range 4 { // as with SOCKS, a login, the connection and the request
					echoWorks(t, conn)
				}
				conn.Close()
			}
			if took := time.Since(start); took > 25*time.Second { // with long lines, 36 to 50, and otherwise up to 17 on a busy machine
				t.Errorf("three requests of four steps took %v", took)
			}
			for time.Since(start) < 5*time.Second {
				time.Sleep(10 * time.Millisecond)
			}
			// A query has room for about 30 bytes, but there are headers, the requests and polls. Usually, it is 21,
			// and with needless copies 16.
			perQuery := float64(uploaded.Load()-before) / float64(p.queries.Load()-queries)
			if t.Logf("%.0f bytes of the uploads in each query", perQuery); perQuery < 19 {
				t.Errorf("only %.0f bytes of the uploads in each query, expected about 21", perQuery)
			}
		})
	}
}
