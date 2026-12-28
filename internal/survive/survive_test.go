package survive

import (
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
)

// packets is a connection with some packets. Reading "read" panics.
type packets []string

func (p *packets) ReadFrom(buf []byte) (int, net.Addr, error) {
	if len(*p) == 0 {
		return 0, nil, io.EOF
	}
	next := (*p)[0]
	*p = (*p)[1:]
	if next == "read" {
		panic(next)
	}
	return copy(buf, next), nil, nil
}

// handle returns the packets that a loop has handled. The packet "bad" makes it panic.
func handle(conn *packets, onPanic func(any)) (handled []string, err error) {
	err = Loop(conn, onPanic, func(conn Reader) error {
		buf := make([]byte, 10)
		for {
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				return err
			}
			if string(buf[:n]) == "bad" {
				_ = buf[n+len(buf)]
			}
			handled = append(handled, string(buf[:n]))
		}
	})
	return handled, err
}

func TestLoop(t *testing.T) {
	var reasons []string
	handled, err := handle(&packets{"bad", "1", "2", "bad", "bad", "3"}, func(v any) { reasons = append(reasons, Reason(v)) })
	if !slices.Equal(handled, []string{"1", "2", "3"}) || err != io.EOF {
		t.Errorf("handled %q, %v", handled, err)
	}
	if want := "runtime error: index out of range [13] with length 10"; !slices.Equal(reasons, []string{want, want, want}) {
		t.Errorf("panics %q", reasons)
	}
}

// Without a packet that is gone then, going on could mean an endless loop.
func TestLoopOtherPanics(t *testing.T) {
	read := func(conn Reader) error {
		for {
			if _, _, err := conn.ReadFrom(nil); err != nil {
				panic("error")
			}
		}
	}
	for _, test := range []struct {
		name string
		conn packets
		loop func(Reader) error
		want string // the panic that goes on
	}{
		{"in the connection", packets{"1", "read"}, read, "read"},
		{"because of an error", packets{"1"}, read, "error"},
		{"before the first packet", packets{"1"}, func(Reader) error { panic("beginning") }, "beginning"},
	} {
		t.Run(test.name, func(t *testing.T) {
			defer func() {
				if v := recover(); v != test.want {
					t.Errorf("panic %v, expected %q", v, test.want)
				}
			}()
			Loop(&test.conn, func(v any) { panic(fmt.Sprintf("recovered: %v", v)) }, test.loop)
		})
	}
}

// A panic because of a packet does not change that.
func TestLoopOtherPanicAfterPacket(t *testing.T) {
	calls := 0
	defer func() {
		if v := recover(); v != "beginning" || calls != 2 {
			t.Errorf("panic %v after %d calls", v, calls)
		}
	}()
	Loop(&packets{"1", "2"}, func(any) {
		if calls > 1 {
			panic("recovered")
		}
	}, func(conn Reader) error {
		if calls++; calls == 2 {
			panic("beginning")
		}
		conn.ReadFrom(nil)
		panic("packet")
	})
}

//go:noinline
func fail(list []string, i int) string { return list[i] }

// The stack has the function that has failed, but no arguments, as debug.Stack does.
func TestStack(t *testing.T) {
	defer func() {
		recover()
		stack := Stack()
		if !strings.Contains(stack, "survive.fail ") || !strings.Contains(stack, "survive_test.go:") || strings.Contains(stack, "0x") {
			t.Errorf("stack:%s", stack)
		}
	}()
	fail(nil, 1)
}

// The log must not have lines or secrets from a packet.
func TestReason(t *testing.T) {
	for _, v := range []any{"secret\nlevel=info", errors.New("secret"), []byte("secret")} {
		if reason := Reason(v); strings.Contains(reason, "secret") || strings.Contains(reason, "\n") || reason == "" {
			t.Errorf("reason %q for %T", reason, v)
		}
	}
}
