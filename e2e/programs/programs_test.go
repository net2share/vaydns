// Package programs tests the client and the server as users run them, on every
// system: it builds them, makes keys, sends data through a tunnel and stops them.
package programs

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sync"
	"testing"
	"time"
)

const patience = 30 * time.Second

// program is a running program.
type program struct {
	cmd    *exec.Cmd
	addr   string        // where it listens for TCP
	exited chan struct{} // closed when it has ended
	mu     sync.Mutex
	log    bytes.Buffer
}

var listening = regexp.MustCompile(`listening on (127\.0\.0\.1:[0-9]+)`)

// start returns when the program listens. It returns nil if the program has ended.
func start(t *testing.T, name string, args ...string) *program {
	t.Helper()
	p := &program{cmd: exec.Command(name, args...), exited: make(chan struct{})}
	prepare(p.cmd)
	stderr, err := p.cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		p.cmd.Process.Kill()
		<-p.exited
		if t.Failed() {
			t.Logf("%s:\n%s", filepath.Base(name), &p.log)
		}
	})
	addr := make(chan string, 1)
	go func() {
		for lines := bufio.NewScanner(stderr); lines.Scan(); {
			p.mu.Lock()
			p.log.WriteString(lines.Text() + "\n")
			p.mu.Unlock()
			if m := listening.FindStringSubmatch(lines.Text()); m != nil && p.addr == "" {
				p.addr = m[1]
				addr <- p.addr
			}
		}
		p.cmd.Wait()
		close(p.exited)
	}()
	select {
	case <-addr:
	case <-p.exited:
		t.Logf("%s has ended", filepath.Base(name))
		return nil
	case <-time.After(patience):
		t.Fatalf("%s does not listen", filepath.Base(name))
	}
	return p
}

// stopped stops the program as a user or the system does.
func (p *program) stopped(t *testing.T) {
	t.Helper()
	if err := stop(p.cmd.Process); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.exited:
	case <-time.After(patience):
		t.Fatalf("%s does not stop", filepath.Base(p.cmd.Path))
	}
	if !p.cmd.ProcessState.Success() {
		t.Errorf("%s: %v", filepath.Base(p.cmd.Path), p.cmd.ProcessState)
	}
}

func TestPrograms(t *testing.T) {
	dir := t.TempDir()
	// Without -buildvcs=false, this fails if git does not trust the owner of the folder.
	build := exec.Command("go", "build", "-buildvcs=false", "-trimpath", "-ldflags=-s -w", "-o", dir+string(filepath.Separator),
		"github.com/net2share/vaydns/vaydns-server", "github.com/net2share/vaydns/vaydns-client")
	build.Env = append(os.Environ(), "CGO_ENABLED=0") // like the releases
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	server, client := filepath.Join(dir, "vaydns-server"+suffix), filepath.Join(dir, "vaydns-client"+suffix)
	privkey, pubkey := filepath.Join(dir, "server.key"), filepath.Join(dir, "server.pub")
	if out, err := exec.Command(server, "-gen-key", "-privkey-file", privkey, "-pubkey-file", pubkey).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}

	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	var addr string
	var s *program
	for try := 0; s == nil && try < 5; try++ { // another program can take the port before the server does
		free, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = free.LocalAddr().String()
		free.Close()
		// Its log names the address for TCP only.
		s = start(t, server, "-udp", addr, "-tcp", "127.0.0.1:0", "-domain", "t.example.com", "-privkey-file", privkey, "-upstream", upstream.Addr().String())
	}
	c := start(t, client, "-udp", addr, "-domain", "t.example.com", "-pubkey-file", pubkey, "-listen", "127.0.0.1:0")
	if s == nil || c == nil {
		t.Fatal("a program does not start")
	}
	for _, size := range []int{10, 200_000} {
		if err := echo(c.addr, size); err != nil {
			t.Fatalf("%d bytes: %v", size, err)
		}
	}
	c.stopped(t)
	s.stopped(t)
}

// echo sends data through the tunnel and gets it back.
func echo(addr string, size int) error {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * patience))
	data, got := make([]byte, size), make([]byte, size)
	rand.Read(data)
	go conn.Write(data)
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if !bytes.Equal(data, got) {
		return errors.New("the data has changed")
	}
	return nil
}
