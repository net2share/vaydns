package main

import (
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// The start of the server does not allocate much memory. What is free again counts as well,
// because the system gets it back late.
func TestStartMemory(t *testing.T) {
	const typeName = "VAYDNS_TEST_START_MEMORY"
	name := os.Getenv(typeName)
	if name == "" {
		for _, name := range []string{"txt", "a", "cname", "all"} {
			// In a process of its own, the memory of other tests does not count.
			cmd := exec.Command(os.Args[0], "-test.run=^TestStartMemory$", "-test.v")
			cmd.Env = append(os.Environ(), typeName+"="+name)
			out, err := cmd.CombinedOutput()
			t.Logf("%s:\n%s", name, out)
			if err != nil {
				t.Error(name, err)
			}
		}
		return
	}

	var err error
	if name == "all" {
		recordType = allTypes
	} else if recordType, err = dns.ParseRecordType(name); err != nil {
		t.Fatal(err)
	}
	server, conn := udpPair(t)
	query := queryWith(t, nil) // gets an error
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	goRun(t, server, func() {
		run(make([]byte, 32), oneDomain(testDomain), "127.0.0.1:9", server, nil, nil, defaultIdleTimeout, defaultKeepAlive,
			turbotunnel.QueueSize, turbotunnel.QueueSize/2, turbotunnel.DefaultQueueOverflowMode, turbotunnel.WireConfig{})
	})
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := conn.Read(make([]byte, 4096)); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("%d bytes allocated", allocated)
	if allocated > 1_000_000 {
		t.Error("the start allocates too much memory")
	}
}
