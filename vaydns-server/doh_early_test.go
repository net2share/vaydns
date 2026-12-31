package main

import (
	"context"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
)

// firstHandshake calls begins before the first handshake of a resolver, and ends when the client is about to send
// the last part of it.
type firstHandshake struct {
	*network
	begins, ends func()
	used         atomic.Bool
}

type handshakeConn struct {
	net.Conn
	first  *firstHandshake
	writes atomic.Int32
}

func (f *firstHandshake) dial(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := f.network.dial(ctx, network, address)
	if err != nil || f.used.Swap(true) {
		return conn, err
	}
	return &handshakeConn{Conn: conn, first: f}, nil
}

func (c *handshakeConn) Write(p []byte) (int, error) {
	switch c.writes.Add(1) {
	case 1:
		c.first.begins()
	case 2: // after the ClientHello
		c.first.ends()
	}
	return c.Conn.Write(p)
}

// The first request to a DoH resolver makes a connection before the HTTP transport asks for one. When the resolver
// leaves the list just then, or the tunnel ends, only the tunnel can close it. No request that is under way is cut off
// by another list, neither to the one that leaves nor to the one that stays.
func TestDoHClosedDuringFirstRequest(t *testing.T) {
	trustTestServers(t)
	server, pubkey := newEchoServer(t)
	plain := newFront(t, server).udp
	for _, kind := range []string{"HTTP/1.1", "HTTP/2"} {
		var cut, left atomic.Int32 // requests that the client has ended, and those to the one that leaves
		resolver := &resolverServer{serverAddr: server}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			resolver.serveHTTP(w, r)
			time.Sleep(10 * time.Millisecond)
			if r.Context().Err() != nil {
				cut.Add(1)
			}
			if r.URL.Path == "/leaves" {
				left.Add(1)
			}
		}))
		srv.EnableHTTP2 = kind == "HTTP/2"
		srv.StartTLS()
		t.Cleanup(srv.Close)
		doh := func(path string, dial func(context.Context, string, string) (net.Conn, error)) client.Resolver {
			return client.Resolver{ResolverType: client.ResolverTypeDOH, ResolverAddr: srv.URL + path, Fingerprints: "Firefox_120", DialContext: dial}
		}
		// run begins with two resolvers, adds another one, and calls ends during its first handshake.
		run := func(t *testing.T, begins, ends func(tunnel *client.Tunnel, two []client.Resolver)) (tunnel *client.Tunnel, conn net.Conn, leaves, stays *network) {
			leaves, stays = newNetwork(), newNetwork()
			two := []client.Resolver{plain, doh("/stays", stays.dial)}
			tunnel = newClientWith(t, pubkey, two...)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			conn, err := tunnel.Dial(ctx)
			if err != nil {
				t.Error(err)
				return
			}
			done := make(chan struct{})
			first := &firstHandshake{network: leaves, begins: func() { begins(tunnel, two) }, ends: func() { ends(tunnel, two); close(done) }}
			if err := tunnel.SetResolvers(append(two[:2:2], doh("/leaves", first.dial))); err != nil {
				t.Error(err)
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Error("no handshake with the new resolver")
			}
			return
		}
		nothing := func(*client.Tunnel, []client.Resolver) {}

		t.Run(kind+", another list", func(t *testing.T) {
			tunnel, conn, leaves, stays := run(t, nothing, func(tunnel *client.Tunnel, two []client.Resolver) {
				if err := tunnel.SetResolvers(two); err != nil {
					t.Error(err)
				}
			})
			if t.Failed() {
				return
			}
			if err := roundTrip(conn, 2000); err != nil {
				t.Errorf("after SetResolvers: %v", err)
			}
			waitFor(t, "the end of the connections to the one that has left", func() bool { return leaves.open.Load() == 0 })
			if n, m := cut.Load(), left.Load(); n > 0 || m == 0 {
				t.Errorf("%d requests were cut off; the one that has left got %d", n, m)
			}
			if stays.open.Load() == 0 {
				t.Error("no connection to the one that stays is open")
			}
			tunnel.Close()
			waitFor(t, "the end of all connections", func() bool { return stays.open.Load() == 0 })
		})

		// The end takes a moment. Now and then, it comes after the handshake, but before the request goes on.
		end := func(tunnel *client.Tunnel, _ []client.Resolver) {
			go tunnel.Close()
			time.Sleep(time.Duration(rand.Intn(1500)) * time.Microsecond)
		}
		for name, begins := range map[string]func(*client.Tunnel, []client.Resolver){
			"end": nothing,
			"end after Reset": func(tunnel *client.Tunnel, _ []client.Resolver) {
				tunnel.Reset()
				time.Sleep(100 * time.Millisecond) // then the old connections only wait for late answers
			},
		} {
			t.Run(kind+", "+name, func(t *testing.T) {
				var mu sync.Mutex
				var networks []*network
				var all sync.WaitGroup
				for range 8 {
					all.Go(func() {
						for range 5 {
							_, _, leaves, stays := run(t, begins, end)
							mu.Lock()
							networks = append(networks, leaves, stays)
							mu.Unlock()
						}
					})
				}
				all.Wait()
				waitFor(t, "the end of all connections", func() bool {
					for _, n := range networks {
						if n.open.Load() > 0 {
							return false
						}
					}
					return true
				})
			})
		}
	}
}
