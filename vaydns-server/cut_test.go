package main

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
	log "github.com/sirupsen/logrus"
)

// isCut reports whether err is what a program sees when something is missing.
func isCut(err error) bool {
	return err != nil && err != io.EOF && !errors.Is(err, os.ErrDeadlineExceeded)
}

// When the session is lost during a download, the program must not take what it has got for
// all of it. It gets everything that has arrived first. Every other end is a normal one, also
// when the session is lost later.
func TestCutDownload(t *testing.T) {
	const size = 600_000 // the client keeps up to 1 MB of a stream
	serverAddr, pubkey := newServer(t, func(conn net.Conn) {
		request := make([]byte, 4)
		if _, err := io.ReadFull(conn, request); err != nil {
			return
		}
		conn.Write(make([]byte, size))
		if string(request) == "part" {
			io.Copy(io.Discard, conn) // more would follow
		}
	})
	certificates := httptest.NewUnstartedServer(nil)
	certificates.StartTLS()
	defer certificates.Close()
	for _, way := range []string{"ListenAndServe", "Serve", "Serve with TLS"} {
		t.Run(way, func(t *testing.T) {
			p := newPath(t, "UDP", serverAddr, pubkey)
			tunnel := p.newTunnel(t)
			quickOutages(tunnel)
			s := recordStates(tunnel)
			addr := freeAddr(t)
			done := make(chan error, 1)
			if way == "ListenAndServe" {
				go func() { done <- tunnel.ListenAndServe(addr) }()
			} else {
				ln, err := net.Listen("tcp", addr)
				if err != nil {
					t.Fatal(err)
				}
				if way == "Serve with TLS" {
					ln = tls.NewListener(ln, certificates.TLS)
				}
				go func() { done <- tunnel.Serve(t.Context(), ln) }()
			}
			request := func(what string) net.Conn {
				t.Helper()
				conn := dialLocal(t, "tcp", addr)
				if way == "Serve with TLS" {
					conn = tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
				}
				conn.SetDeadline(time.Now().Add(40 * time.Second))
				if _, err := conn.Write([]byte(what)); err != nil {
					t.Fatal(err)
				}
				return conn
			}
			read := func(conn net.Conn, n int) {
				t.Helper()
				if _, err := io.ReadFull(conn, make([]byte, n)); err != nil {
					t.Fatal(err)
				}
			}
			if n, err := io.Copy(io.Discard, request("full")); n != size || err != nil {
				t.Errorf("a full download: %d bytes, %v", n, err)
			}

			part, slowPart, slowFull := request("part"), request("part"), request("full")
			read(slowPart, 1) // now, the server sends the rest
			read(slowFull, 1)
			read(part, size)
			time.Sleep(500 * time.Millisecond) // the other two arrive as well
			p.silent.Store(true)
			waitFor(t, "the end of the session", func() bool { return s.count(client.StateDisconnected) > 0 })
			if n, err := io.Copy(io.Discard, part); n != 0 || !isCut(err) {
				t.Errorf("a cut download ends with %v", err)
			}
			if n, err := io.Copy(io.Discard, slowFull); n != size-1 || err != nil {
				t.Errorf("a slow program got %d of %d bytes and %v", n, size-1, err)
			}
			if n, err := io.Copy(io.Discard, slowPart); n != size-1 && runtime.GOOS != "windows" || !isCut(err) {
				t.Errorf("a slow program got %d of %d bytes of a cut download and %v", n, size-1, err)
			}

			// Close cuts connections as well, also one that has not got a stream.
			p.silent.Store(false)
			part = request("part")
			read(part, size)
			tunnel.Close()
			if n, err := io.Copy(io.Discard, part); n != 0 || !isCut(err) {
				t.Errorf("after Close, a download ends with %v", err)
			}
			if err := <-done; !errors.Is(err, net.ErrClosed) {
				t.Errorf("returned %v", err)
			}
		})
	}
}

// The same for the program behind the server, during an upload.
func TestCutUpload(t *testing.T) {
	const size = 600_000 // the server keeps up to 1 MB of a stream
	type result struct {
		n   int64
		err error
	}
	slow, fast := make(chan result, 10), make(chan result, 10)
	resume := make(chan struct{})
	serverAddr, pubkey := newServerWithTimeout(t, time.Second, func(conn net.Conn) {
		kind := make([]byte, 4)
		if _, err := io.ReadFull(conn, kind); err != nil {
			return
		}
		if string(kind) == "slow" {
			<-resume
			n, err := io.Copy(io.Discard, conn)
			slow <- result{n, err}
			return
		}
		n, err := io.Copy(io.Discard, conn)
		fast <- result{n, err}
	})
	hook := recordLog(t, log.WarnLevel)
	p := newPath(t, "UDP", serverAddr, pubkey)
	tunnel := p.newTunnel(t)
	s := recordStates(tunnel)
	upload := func(kind string, data int) net.Conn {
		t.Helper()
		conn := mustDial(t, tunnel)
		conn.SetDeadline(time.Now().Add(40 * time.Second))
		if _, err := conn.Write(append([]byte(kind), make([]byte, data)...)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	get := func(ch chan result) result {
		t.Helper()
		select {
		case r := <-ch:
			return r
		case <-time.After(40 * time.Second):
			t.Fatal("the upload does not end")
			return result{}
		}
	}

	upload("fast", size).Close()
	if r := get(fast); r.n != size || r.err != nil {
		t.Errorf("a full upload: %d bytes, %v", r.n, r.err)
	}

	upload("slow", 200_000).Close() // all of it has arrived when the session is lost
	upload("slow", 200_000)
	upload("fast", 1000)
	time.Sleep(500 * time.Millisecond)
	p.silent.Store(true)
	if r := get(fast); r.n != 1000 || !isCut(r.err) {
		t.Errorf("a cut upload: %d bytes, %v", r.n, r.err)
	}
	if n := s.count(client.StateDisconnected); n > 1 {
		t.Errorf("%d sessions of the client have ended", n)
	}
	close(resume)
	first, second := get(slow), get(slow)
	if isCut(first.err) {
		first, second = second, first
	}
	if first.n != 200_000 || first.err != nil {
		t.Errorf("a slow program got %d bytes of a full upload and %v", first.n, first.err)
	}
	if second.n != 200_000 && runtime.GOOS != "windows" || !isCut(second.err) {
		t.Errorf("a slow program got %d bytes of a cut upload and %v", second.n, second.err)
	}
	// The server closes these connections itself, so that is nothing to warn of.
	time.Sleep(100 * time.Millisecond)
	if n := logged(hook, "stream←upstream"); n > 0 {
		t.Errorf("%d warnings about connections to the program", n)
	}
}

// A program that has finished first gets a normal end.
func TestUpstreamEndsFirst(t *testing.T) {
	ends := make(chan error, 1)
	serverAddr, pubkey := newServer(t, func(conn net.Conn) {
		conn.Write([]byte("answer"))
		conn.(*net.TCPConn).CloseWrite()
		_, err := io.Copy(io.Discard, conn)
		ends <- err
	})
	conn := mustDial(t, newPath(t, "UDP", serverAddr, pubkey).newTunnel(t))
	conn.Write([]byte("request"))
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if data, err := io.ReadAll(conn); err != nil || string(data) != "answer" {
		t.Errorf("got %q and %v", data, err)
	}
	select {
	case err := <-ends:
		if err != nil {
			t.Errorf("the program gets %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Error("the program gets no end")
	}
}
