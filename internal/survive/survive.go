// Package survive keeps a receive loop running when the handling of a packet panics. Without
// it, one packet from anybody could end the whole program, and do so again after every start.
//
// It is only for code that leaves nothing half done and no lock locked when it panics. What
// cannot be recovered in Go, such as concurrent map writes, still ends the program.
package survive

import (
	"fmt"
	"net"
	"runtime"
	"strings"
)

// Reader is what a receive loop needs of a net.PacketConn.
type Reader interface {
	ReadFrom(p []byte) (n int, addr net.Addr, err error)
}

// Loop calls loop, which reads packets from the connection that it gets, and returns when that
// returns. If the handling of a packet panics, only this packet is lost: Loop passes the
// value of the panic to onPanic, and calls loop again. All other panics go on, such as one in
// conn.ReadFrom, or because of an error that it has returned: without a packet that is gone
// then, the same could happen again and again.
func Loop(conn Reader, onPanic func(v any), loop func(Reader) error) error {
	r := &reader{Reader: conn}
	for {
		if again, err := r.call(onPanic, loop); !again {
			return err
		}
	}
}

// reader knows whether the loop is handling a packet.
type reader struct {
	Reader
	handling bool
}

func (r *reader) ReadFrom(p []byte) (int, net.Addr, error) {
	r.handling = false
	n, addr, err := r.Reader.ReadFrom(p)
	r.handling = err == nil
	return n, addr, err
}

func (r *reader) call(onPanic func(v any), loop func(Reader) error) (again bool, err error) {
	r.handling = false
	defer func() {
		if !r.handling {
			return // if this is a panic, it goes on
		}
		if v := recover(); v != nil {
			onPanic(v)
			again = true
		}
	}()
	return false, loop(r)
}

// Reason describes the value of a panic for the log. It never has anything from the packet,
// except for a number: other errors than those of the runtime could contain a part of it.
func Reason(v any) string {
	if err, ok := v.(runtime.Error); ok {
		return err.Error()
	}
	return fmt.Sprintf("a panic with a value of type %T", v)
}

// Stack returns the functions and lines that have led to the panic, for the log. It is for
// onPanic, or a deferred function that recovers. debug.Stack also has the arguments of the
// functions, and those can be from the packet.
func Stack() string {
	var callers [50]uintptr
	frames := runtime.CallersFrames(callers[:runtime.Callers(2, callers[:])])
	var stack strings.Builder
	for more := true; more; {
		var frame runtime.Frame
		frame, more = frames.Next()
		fmt.Fprintf(&stack, "\n%s %s:%d", frame.Function, frame.File, frame.Line)
	}
	return stack.String()
}
