package main

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
)

// newEchoServer starts a server for t.example.com, with an upstream that sends
// back what it receives. A client can use the server as its resolver.
func newEchoServer(t *testing.T) (resolverAddr, pubkey string) {
	return newServer(t, func(conn net.Conn) { io.Copy(conn, conn) })
}

// newServer is like newEchoServer, with an upstream that handles each connection
// with serve.
func newServer(t *testing.T, serve func(net.Conn)) (resolverAddr, pubkey string) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upstream.Close() })
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				serve(conn)
			}()
		}
	}()
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dnsConn.Close() })
	go run(privkey, domain, upstream.Addr().String(), dnsConn, nil, nil, defaultIdleTimeout, defaultKeepAlive,
		100, 100, turbotunnel.QueueOverflowDrop, turbotunnel.WireConfig{ClientIDSize: 2})
	return dnsConn.LocalAddr().String(), hex.EncodeToString(noise.PubkeyFromPrivkey(privkey))
}

// echo sends a message over conn and waits until it comes back.
func echo(conn net.Conn) error {
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := conn.Write([]byte("message")); err != nil {
		return err
	}
	_, err := io.ReadFull(conn, make([]byte, len("message")))
	return err
}

// Close and the end of the context must stop a client that has connections, and
// the client can start again.
func TestStopClient(t *testing.T) {
	resolverAddr, pubkey := newEchoServer(t)
	resolver, err := client.NewResolver(client.ResolverTypeUDP, resolverAddr)
	if err != nil {
		t.Fatal(err)
	}
	server, err := client.NewTunnelServer("t.example.com", pubkey)
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := client.NewTunnel(resolver, server)
	if err != nil {
		t.Fatal(err)
	}
	tunnel.SessionCheckInterval = time.Hour
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	errStop := errors.New("stop")
	for i := 0; i < 4; i++ {
		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		stop, expected := func() { tunnel.Close() }, net.ErrClosed
		if i%2 == 1 {
			stop, expected = func() { cancel(errStop) }, errStop
		}
		done := make(chan error, 1)
		go func() { done <- tunnel.ListenAndServeContext(ctx, addr) }()
		var conns []net.Conn
		for start := time.Now(); len(conns) < 3; {
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				if time.Since(start) > 20*time.Second {
					t.Fatal(err)
				}
				time.Sleep(10 * time.Millisecond)
				continue
			}
			defer conn.Close()
			if err := echo(conn); err != nil {
				t.Fatal(err)
			}
			conns = append(conns, conn)
		}
		stop()
		select {
		case err := <-done:
			if !errors.Is(err, expected) {
				t.Errorf("returned %v, expected %v", err, expected)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("still running after 20 seconds")
		}
		for _, conn := range conns {
			if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("a connection is still open: %v", err)
			}
		}
	}
}

// blockedWrites returns how many connections of local programs the client cannot
// write to at the moment.
func blockedWrites() (n int) {
	buf := make([]byte, 1<<22)
	for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		if strings.Contains(g, "client.(*Tunnel).handleConn.") && strings.Contains(g, "waitWrite(") {
			n++
		}
	}
	return n
}

// Close must also close the connection of a program that has stopped reading, such as
// a paused download.
func TestClosePausedDownload(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("blockedWrites does not recognise blocked writes there")
	}
	resolverAddr, pubkey := newServer(t, func(conn net.Conn) {
		for err := error(nil); err == nil; {
			_, err = conn.Write(make([]byte, 1<<16))
		}
	})
	resolver, err := client.NewResolver(client.ResolverTypeUDP, resolverAddr)
	if err != nil {
		t.Fatal(err)
	}
	server, err := client.NewTunnelServer("t.example.com", pubkey)
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := client.NewTunnel(resolver, server)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	done := make(chan error, 1)
	go func() { done <- tunnel.ListenAndServe(addr) }()
	var conn net.Conn
	waitFor(t, "the client", func() bool {
		conn, err = net.Dial("tcp", addr)
		return err == nil
	})
	defer conn.Close()
	waitFor(t, "the download to stand still", func() bool { return blockedWrites() == 1 })
	tunnel.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Errorf("returned %v", err)
	}
	waitFor(t, "the connection to be closed", func() bool { return blockedWrites() == 0 })
}
