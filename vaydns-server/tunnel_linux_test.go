package main

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/client"
)

const (
	testSessionCheckInterval = 100 * time.Millisecond
	testMaxFiles             = 100
)

// runClient is the client of TestClientWithoutFreeFiles. It has a process of its
// own, because the limit of open files counts for a whole process.
func runClient(t *testing.T, way, resolverAddr, pubkey, listenAddr string) {
	log.SetLevel(log.DebugLevel)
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
	tunnel.SessionCheckInterval = testSessionCheckInterval
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: testMaxFiles, Max: testMaxFiles}); err != nil {
		t.Fatal(err)
	}
	go func() {
		io.Copy(io.Discard, os.Stdin) // until the test closes it
		for fd := 3; fd < testMaxFiles; fd++ {
			if v, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN); err == nil && v != 0 {
				syscall.Shutdown(fd, syscall.SHUT_RDWR) // the next Accept fails
			}
		}
	}()
	if way == "ListenAndServe" {
		t.Fatalf("client ended: %v", tunnel.ListenAndServe(listenAddr))
	}
	tunnel.Logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Fatalf("client ended: %v", tunnel.Serve(t.Context(), ln))
}

// acceptedLine is what the client logs for every connection it accepts.
var acceptedLine = regexp.MustCompile(`msg="stream [0-9a-f]+:[0-9]+ ready"`)

func TestClientWithoutFreeFiles(t *testing.T) {
	const env = "VAYDNS_TEST_CLIENT"
	if args := strings.Fields(os.Getenv(env)); len(args) == 4 {
		runClient(t, args[0], args[1], args[2], args[3])
	}
	for _, way := range []string{"ListenAndServe", "Serve"} {
		t.Run(way, func(t *testing.T) { testWithoutFreeFiles(t, env, way) })
	}
}

func testWithoutFreeFiles(t *testing.T, env, way string) {
	resolverAddr, pubkey := newEchoServer(t)

	// The client. It listens on a port that was free a moment ago, on an
	// address that no other process uses.
	ln, err := net.Listen("tcp", fmt.Sprintf("127.%d.%d.1:0", os.Getpid()>>8&0xff, os.Getpid()&0xff))
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	logFile, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestClientWithoutFreeFiles$")
	cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%s %s %s %s", env, way, resolverAddr, pubkey, addr))
	cmd.Stdout, cmd.Stderr = logFile, logFile
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() {
		cmd.Wait()
		close(ended)
	}()
	defer func() {
		cmd.Process.Kill()
		<-ended
	}()
	clientLog := func() string {
		p, err := os.ReadFile(logFile.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(p)
	}
	defer func() {
		if t.Failed() {
			t.Logf("log of the client:\n%.3000s", clientLog())
		}
	}()

	dial := func() net.Conn {
		t.Helper()
		for i := 0; ; i++ {
			conn, err := net.Dial("tcp", addr)
			if err == nil {
				t.Cleanup(func() { conn.Close() })
				return conn
			}
			if i == 1000 {
				t.Fatal(err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	open := dial()
	if err := echo(open); err != nil {
		t.Fatal(err)
	}

	// Open more connections than the client can have files.
	start := time.Now()
	var more []net.Conn
	for i := 0; i < testMaxFiles; i++ {
		more = append(more, dial())
	}
	waiting := dial()
	for i := 0; i < 5; i++ {
		time.Sleep(testSessionCheckInterval)
		if err := echo(open); err != nil {
			t.Fatalf("the open connection does not work: %v", err)
		}
	}
	// The client must leave as many files to its UDP workers as it has local
	// connections, so it can accept about 48 of them.
	if n := len(acceptedLine.FindAllString(clientLog(), -1)); n < 2 || n > 60 {
		t.Errorf("the client has accepted %d connections, expected 2 to 60", n)
	}
	for _, conn := range more {
		conn.Close()
	}
	if err := echo(waiting); err != nil {
		t.Fatalf("the waiting connection does not work: %v", err)
	}

	// The client pauses after every error, and warns only now and then.
	retries, warnings := 0, 0
	for _, line := range strings.Split(clientLog(), "\n") {
		if strings.Contains(line, "too many open files; retrying in") {
			retries++
			if strings.Contains(strings.ToLower(line), "level=warn") {
				warnings++
			}
		}
	}
	d := time.Since(start)
	if limit := int(d/testSessionCheckInterval) + 1; retries < 2 || retries > limit {
		t.Errorf("retried %d times in %v, expected 2 to %d", retries, d, limit)
	}
	if limit := int(d/(10*time.Second)) + 1; warnings < 1 || warnings > limit {
		t.Errorf("%d warnings in %v, expected 1 to %d", warnings, d, limit)
	}

	// Another error of the listener ends the client.
	stdin.Close()
	select {
	case <-ended:
		if s := "client ended: accept"; !strings.Contains(clientLog(), s) {
			t.Errorf("no %q in the log", s)
		}
	case <-time.After(20 * time.Second):
		t.Error("the client did not end when its listener failed")
	}
}
