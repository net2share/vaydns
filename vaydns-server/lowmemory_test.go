package main

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"testing"
	"testing/synctest"
	"time"

	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// writeFiles writes files into a new directory, and returns that.
func writeFiles(t *testing.T, files map[string]string) (root string) {
	t.Helper()
	root = t.TempDir()
	for name, text := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestMachineMemory(t *testing.T) {
	const (
		machine = "MemTotal:        2097152 kB\nMemFree:          100000 kB\nMemAvailable:    1048576 kB\n" // 2 GB, half of it is free
		MB      = 1 << 20
		unknown = math.MaxInt64
	)
	for _, test := range []struct {
		name      string
		files     map[string]string
		all, left int64
	}{
		{"nothing", nil, unknown, unknown},
		{"machine", map[string]string{"proc/meminfo": machine}, 2048 * MB, (1024 - 256) * MB},
		{"small machine", map[string]string{"proc/meminfo": "MemTotal: 524288 kB\nMemAvailable: 32768 kB\n"}, 512 * MB, (32 - 64) * MB},
		{"large machine", map[string]string{"proc/meminfo": "MemTotal: 67108864 kB\nMemAvailable: 1048576 kB\n"}, 64 << 30, (1024 - 256) * MB},
		{"no limit", map[string]string{
			"proc/meminfo": machine, "proc/self/cgroup": "0::/a/b\n",
			"sys/fs/cgroup/a/b/memory.max": "max\n", "sys/fs/cgroup/a/b/memory.high": "max\n", "sys/fs/cgroup/a/b/memory.current": "1000\n",
		}, 2048 * MB, (1024 - 256) * MB},
		{"service", map[string]string{
			"proc/meminfo": machine, "proc/self/cgroup": "0::/system.slice/vaydns.service\n",
			"sys/fs/cgroup/system.slice/vaydns.service/memory.max":     "536870912\n",
			"sys/fs/cgroup/system.slice/vaydns.service/memory.current": "209715200\n",
			"sys/fs/cgroup/system.slice/vaydns.service/memory.stat":    "anon 1\ninactive_file 10485760\nactive_file 5\n",
		}, 512 * MB, (512 - 200 + 10 - 64) * MB},
		{"service with MemoryHigh", map[string]string{
			"proc/meminfo": machine, "proc/self/cgroup": "0::/system.slice/vaydns.service\n",
			"sys/fs/cgroup/system.slice/vaydns.service/memory.max":     "max\n",
			"sys/fs/cgroup/system.slice/vaydns.service/memory.high":    "268435456\n",
			"sys/fs/cgroup/system.slice/vaydns.service/memory.current": "104857600\n",
		}, 256 * MB, (256 - 100 - 32) * MB},
		{"group above", map[string]string{
			"proc/meminfo": machine, "proc/self/cgroup": "0::/a/b\n",
			"sys/fs/cgroup/a/b/memory.max": "max\n", "sys/fs/cgroup/a/memory.max": "1073741824\n", "sys/fs/cgroup/a/memory.current": "1073741824\n",
		}, 1024 * MB, -128 * MB},
		{"container", map[string]string{
			"proc/meminfo": machine, "proc/self/cgroup": "0::/\n",
			"sys/fs/cgroup/memory.max": "1073741824\n", "sys/fs/cgroup/memory.current": "536870912\n",
		}, 1024 * MB, (1024 - 512 - 128) * MB},
		{"full machine around a container", map[string]string{
			"proc/meminfo": "MemTotal: 2097152 kB\nMemAvailable: 262144 kB\n", "proc/self/cgroup": "0::/\n",
			"sys/fs/cgroup/memory.max": "1073741824\n", "sys/fs/cgroup/memory.current": "104857600\n",
		}, 1024 * MB, 0},
		{"service, version 1 of the groups", map[string]string{
			"proc/meminfo": machine, "proc/self/cgroup": "5:cpu,cpuacct:/x\n4:memory:/system.slice/vaydns.service\n0::/system.slice/vaydns.service\n",
			"sys/fs/cgroup/memory/memory.limit_in_bytes":                             "9223372036854771712\n",
			"sys/fs/cgroup/memory/memory.usage_in_bytes":                             "1073741824\n",
			"sys/fs/cgroup/memory/system.slice/vaydns.service/memory.limit_in_bytes": "536870912\n",
			"sys/fs/cgroup/memory/system.slice/vaydns.service/memory.usage_in_bytes": "209715200\n",
			"sys/fs/cgroup/memory/system.slice/vaydns.service/memory.stat":           "inactive_file 1\ntotal_inactive_file 10485760\n",
		}, 512 * MB, (512 - 200 + 10 - 64) * MB},
		{"container, version 1", map[string]string{ // the name is from outside
			"proc/meminfo": machine, "proc/self/cgroup": "4:memory:/docker/abc\n",
			"sys/fs/cgroup/memory/memory.limit_in_bytes": "1073741824\n", "sys/fs/cgroup/memory/memory.usage_in_bytes": "536870912\n",
		}, 1024 * MB, (1024 - 512 - 128) * MB},
		{"rubbish", map[string]string{"proc/meminfo": "MemTotal: x kB\nMemAvailable:\n", "proc/self/cgroup": "0::\nx\n4:memory:\n"}, unknown, unknown},
	} {
		if all, left := machineMemory(writeFiles(t, test.files)); all != test.all || left != test.left {
			t.Errorf("%s: %d bytes, %d of them left, expected %d and %d", test.name, all, left, test.all, test.left)
		}
	}
}

func TestSilentMemory(t *testing.T) {
	machine := func(gb int) map[string]string {
		return map[string]string{"proc/meminfo": fmt.Sprintf("MemTotal: %d kB\nMemAvailable: 1000 kB\n", gb<<20)}
	}
	inContainer := func(files map[string]string, limit string) map[string]string {
		files["proc/self/cgroup"], files["sys/fs/cgroup/memory.max"], files["sys/fs/cgroup/memory.current"] = "0::/\n", limit+"\n", "1000\n"
		return files
	}
	for _, test := range []struct {
		value, name string
		files       map[string]string
		expected    int64 // or -1 for an error
	}{
		{"auto", "1 GB", machine(1), 1 << 30},
		{"auto", "2 GB", machine(2), 1 << 30},
		{"auto", "8 GB", machine(8), 4 << 30},
		{"auto", "64 GB", machine(64), 32 << 30},
		{"auto", "a container with 512 MB on 64 GB", inContainer(machine(64), "536870912"), 1 << 30},
		{"auto", "a container with 4 GB on 64 GB", inContainer(machine(64), "4294967296"), 2 << 30},
		{"auto", "a container without a limit on 64 GB", inContainer(machine(64), "max"), 32 << 30},
		{"auto", "a container with 4 GB that hides the memory of the computer", inContainer(map[string]string{}, "4294967296"), 2 << 30},
		{"auto", "a container without a limit that hides it", inContainer(map[string]string{}, "max"), 256 << 20},
		{"auto", "a system that does not say it", nil, 256 << 20},
		{"none", "8 GB", machine(8), 0},
		{"1", "8 GB", machine(8), 1 << 20},
		{"9000", "8 GB", machine(8), 9000 << 20}, // more than auto, as somebody wants it
		{"9223372036854775807", "8 GB", machine(8), 1 << 60},
		{"0", "8 GB", machine(8), -1},
		{"-1", "8 GB", machine(8), -1},
		{"", "8 GB", machine(8), -1},
		{"1.5", "8 GB", machine(8), -1},
		{"Auto", "8 GB", machine(8), -1},
	} {
		n, err := silentMemory(test.value, writeFiles(t, test.files))
		if err != nil {
			n = -1
		}
		if n != test.expected {
			t.Errorf("%q with %s: %d bytes, %v, expected %d", test.value, test.name, n, err, test.expected)
		}
	}
}

func TestMemoryGoal(t *testing.T) {
	for _, test := range []struct {
		name            string
		left, all, used int64
		limit, tooMuch  int64
	}{
		{"nobody says", math.MaxInt64, 100, 50, math.MaxInt64, 0},
		{"much is left", 1000, 100, 50, 1100, 0},
		{"three quarters", 300, 500, 600, 800, 0},
		{"more than three quarters", 300, 500, 640, 800, 40},
		{"nearly all", 0, 800, 720, 900, 120},
		{"others have taken too much", -200, 200, 160, 200, 160},
		{"much too much", -900, 200, 160, 200, 160},
		{"a small server has little left", 0, 52, 40, 56, 1},
	} {
		const mb = 1 << 20
		limit, tooMuch := memoryGoal(test.left, test.all*mb, test.used*mb)
		if test.left != math.MaxInt64 {
			limit, tooMuch = memoryGoal(test.left*mb, test.all*mb, test.used*mb)
			limit /= mb
		}
		if tooMuch /= mb; limit != test.limit || tooMuch != test.tooMuch {
			t.Errorf("%s: %d and %d MB, expected %d and %d", test.name, limit, tooMuch, test.limit, test.tooMuch)
		}
	}
}

// silentFor returns after how long a session with an open stream ends whose client is silent, on a machine with 64 GB, of which some are available.
func silentFor(t *testing.T, conn *kcp.UDPSession, availableMB int) (d time.Duration) {
	t.Helper()
	root := writeFiles(t, map[string]string{"proc/meminfo": fmt.Sprintf("MemTotal: %d kB\nMemAvailable: %d kB\n", 64<<20, availableMB<<10)})
	synctest.Test(t, func(t *testing.T) {
		table, done := newSessionTable(10*time.Second), make(chan struct{})
		go watchMemory(table, root, done)
		defer close(done)
		start := time.Now()
		table.add(conn)
		if err := table.accept(conn); err != nil {
			t.Fatal(err)
		}
		table.serve(conn, closing{openStreams(1), func() { d = time.Since(start); table.remove(conn) }})
		table.establish(conn)
		table.wait(conn, true)
		time.Sleep(3 * time.Minute)
		synctest.Wait()
	})
	return d
}

// When little memory is left, silent sessions end after 20 seconds, as if nobody waited.
func TestWatchMemory(t *testing.T) {
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(-1))
	t.Setenv("GOMEMLIMIT", "") // as if it were not set
	conn := newTestSession(t, sessionAddr{turbotunnel.ClientID("ab"), 1})
	if d := silentFor(t, conn, 64<<10); d != 2*time.Minute {
		t.Errorf("with much memory, the session ends after %v", d)
	}
	if limit := debug.SetMemoryLimit(-1); limit < 60<<30 || limit > 65<<30 {
		t.Errorf("with much memory, the limit for the garbage collector is %d", limit)
	}
	if d := silentFor(t, conn, 0); d < 20*time.Second || d > 20*time.Second+2*memoryCheck {
		t.Errorf("without memory, the session ends after %v", d)
	}
	if limit := debug.SetMemoryLimit(-1); limit > 1<<30 {
		t.Errorf("without memory, the limit for the garbage collector is %d", limit)
	}
	// What was in use at the last garbage collection can be gone.
	debug.SetMemoryLimit(math.MaxInt64) // the one from before would make Go collect it at once
	debug.FreeOSMemory()
	old := make([]byte, 128<<20)
	runtime.GC()
	runtime.KeepAlive(old)
	old = nil
	if d := silentFor(t, conn, maxSpareMemory>>20+8); d != 2*time.Minute {
		t.Errorf("with memory that is not in use any more, the session ends after %v", d)
	}
}

// A limit that the user has set for the garbage collector stays, and counts like that of a machine.
func TestFixedMemoryLimit(t *testing.T) {
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(-1))
	t.Setenv("GOMEMLIMIT", "set by the user") // Go has read it at the start, so what follows does it in its place
	conn := newTestSession(t, sessionAddr{turbotunnel.ClientID("ab"), 1})
	for limit, expected := range map[int64]time.Duration{50 << 30: 2 * time.Minute, 1 << 20: 20 * time.Second} {
		debug.SetMemoryLimit(limit)
		if d := silentFor(t, conn, 64<<10); d < expected || d > expected+2*memoryCheck {
			t.Errorf("with a limit of %d, the session ends after %v, expected %v", limit, d, expected)
		}
		if got := debug.SetMemoryLimit(-1); got != limit {
			t.Errorf("the limit is %d now, and was %d", got, limit)
		}
	}
}
