package client

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

// The sockets that wait for a late answer do not keep local connections away,
// even if they take all files while accept waits.
func TestAcceptClosesLateSockets(t *testing.T) {
	for _, test := range []struct {
		name  string
		delay time.Duration
	}{{"before", 0}, {"meanwhile", 200 * time.Millisecond}} {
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
			c := &UDPPacketConn{numWorkers: 100, late: make(chan net.PacketConn, 256)}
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
					c.late <- conn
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
			local, err := (&Tunnel{resolverConn: c}).accept(ln, 1)
			<-done
			if err != nil {
				t.Fatal(err)
			}
			local.Close()
		})
	}
}
