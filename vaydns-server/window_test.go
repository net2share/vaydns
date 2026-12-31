package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/net2share/vaydns/noise"
)

// A window that KCP cannot tell the other side must not stop a transfer: 65,536 packets, for example, would be 0. The server's window is for
// uploads, and that of the client for downloads.
func TestLargestWindow(t *testing.T) {
	const size = 200_000
	upstream, upstreamAddr := listenUpstream(t)
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if n, _ := io.CopyN(io.Discard, conn, size); n == size {
					conn.Write(make([]byte, size))
				}
			}()
		}
	}()
	key := bytes.Repeat([]byte{1}, noise.KeyLen)
	for _, test := range []struct {
		serverArgs               string
		queue, window            int // of the client
		serverWarns, clientWarns bool
	}{
		{"-queue-size 131071", 131071, 0, false, false}, // the largest that needs no limit
		{"-queue-size 131072", 0, 0, true, false},
		{"-queue-size 65536 -kcp-window-size 65536", 0, 0, true, false},
		{"", 131072, 0, false, true},
		{"", 65536, 65536, false, true},
		{"-queue-size 200000", 200000, 0, true, true},
	} {
		t.Run(fmt.Sprintf("%s, client %d %d", test.serverArgs, test.queue, test.window), func(t *testing.T) {
			addr := "127.0.0.1:" + freePort(t)
			cmd := exec.Command(os.Args[0], append([]string{"-udp", addr, "-tcp", "none", "-domain", "t.example.com", "-privkey", hex.EncodeToString(key),
				"-upstream", upstreamAddr}, strings.Fields(test.serverArgs)...)...)
			cmd.Env = append(os.Environ(), runServer+"=1")
			var serverLog bytes.Buffer
			cmd.Stderr = &serverLog
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			tunnel := newClient(t, addr, hex.EncodeToString(noise.PubkeyFromPrivkey(key)))
			tunnel.PacketQueueSize, tunnel.KCPWindowSize = test.queue, test.window
			var clientLog bytes.Buffer // slog writes one line after another
			tunnel.Logger = slog.New(slog.NewTextHandler(&clientLog, nil))
			defer func() {
				tunnel.Close()
				cmd.Process.Kill()
				cmd.Wait()
				const warning = "more than KCP can use; using 65535"
				atServer, atClient := strings.Contains(serverLog.String(), warning), strings.Contains(clientLog.String(), warning)
				if atServer != test.serverWarns || atClient != test.clientWarns {
					t.Errorf("a warning of the server: %v, of the client: %v", atServer, atClient)
				}
			}()
			conn := mustDial(t, tunnel)
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(time.Minute)) // for a very busy machine; without the limit, nothing arrives at all
			go conn.Write(make([]byte, size))
			if n, err := io.ReadFull(conn, make([]byte, size)); err != nil {
				t.Errorf("%d of %d bytes have come back: %v", n, size, err)
			}
		})
	}
}
