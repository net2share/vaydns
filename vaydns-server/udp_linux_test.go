package main

import (
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// The buffer for queries is as large as we want it, or as the kernel allows.
func TestUDPReadBuffer(t *testing.T) {
	conn, err := listenDNS("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	limit, err := os.ReadFile("/proc/sys/net/core/rmem_max")
	if err != nil {
		t.Skip(err)
	}
	most, err := strconv.Atoi(strings.TrimSpace(string(limit)))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := conn.(*net.UDPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var size int
	if e := raw.Control(func(fd uintptr) {
		size, err = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	}); e != nil || err != nil {
		t.Fatal(e, err)
	}
	// Linux doubles the number, for its own data.
	if expected := 2 * min(udpReadBuffer, most); size != expected {
		t.Errorf("the buffer has %d bytes, expected %d", size, expected)
	}
}
