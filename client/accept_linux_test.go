package client

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

// The sockets that wait for a late answer, and those of idle workers, do not keep
// local connections away, even if they take all files while accept waits.
func TestAcceptClosesLateSockets(t *testing.T) {
	for _, test := range []struct {
		name    string
		delay   time.Duration
		idle    bool
		several bool // whether it is one of several resolvers
	}{
		{"before", 0, false, false},
		{"meanwhile", 200 * time.Millisecond, false, false},
		{"idle before", 0, true, false},
		{"idle meanwhile", 200 * time.Millisecond, true, false},
		{"before, several resolvers", 0, false, true},
		{"idle meanwhile, several resolvers", 200 * time.Millisecond, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			program, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer syscall.Close(program)

			var limit syscall.Rlimit
			if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: 256, Max: limit.Max}); err != nil {
				t.Fatal(err)
			}
			defer syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit)
			c := &UDPPacketConn{numWorkers: 100, late: make(chan net.PacketConn, 256), idle: make(map[*keptSocket]bool)}
			defer c.closeLate()
			useAllFiles := func() {
				for {
					conn, err := net.ListenPacket("udp", "127.0.0.1:0")
					if errors.Is(err, syscall.EMFILE) {
						return
					}
					if err != nil {
						t.Error(err)
						return
					}
					if test.idle {
						c.sockets.Add(1)
						c.closing.Lock()
						c.idle[&keptSocket{conn: conn}] = true
						c.closing.Unlock()
					} else {
						c.late <- conn
					}
				}
			}
			if test.delay == 0 {
				useAllFiles()
			}
			done := make(chan struct{})
			time.AfterFunc(test.delay, func() {
				defer close(done)
				if test.delay != 0 {
					useAllFiles()
				}
				if err := syscall.Connect(program, &syscall.SockaddrInet4{Port: ln.Addr().(*net.TCPAddr).Port, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
					t.Error(err)
				}
			})
			ln.SetDeadline(time.Now().Add(10 * time.Second))
			var resolverConn net.PacketConn = c
			if test.several {
				resolverConn = severalConns(&TLSPacketConn{}, c)
			}
			f := &forwarder{link: &link{tr: transport{resolverConn: resolverConn}}, ln: ln}
			f.open.Store(1)
			local, err := f.accept()
			<-done
			if err != nil {
				t.Fatal(err)
			}
			local.Close()
		})
	}
}
