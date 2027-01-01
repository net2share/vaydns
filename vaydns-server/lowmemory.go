package main

import (
	"fmt"
	"math"
	"os"
	slashpath "path"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// memoryCheck is how often a server looks how much memory is left.
	memoryCheck = time.Second
	// maxSpareMemory is the most that stays free for the system and for other programs. It is an eighth of the memory if that is less.
	maxSpareMemory = 256 << 20
	// minSpare is what the garbage collector gets at least beyond what is in use, also if the machine has less left. With less, it would run
	// all the time during a download.
	minSpare = 16 << 20
	// defaultSilentMemory is the limit of -max-silent-memory auto where the system does not say how much memory there is, and minSilentMemory
	// the least where it does.
	defaultSilentMemory = 256 << 20
	minSilentMemory     = 1 << 30
)

// machineMemory returns how much memory this process can have in all, and how much more it can take now, in bytes, or math.MaxInt64 twice if
// nobody says. Something always stays free, so left can be negative. What counts is the machine, and each limit of a container or a service
// (MemoryMax= and MemoryHigh= of systemd), also if other programs share it. root is "/", except in tests.
func machineMemory(root string) (all, left int64) {
	read := func(name ...string) string {
		data, _ := os.ReadFile(filepath.Join(append([]string{root}, name...)...))
		return string(data)
	}
	number := func(text string) (int64, bool) {
		n, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
		return n, err == nil && n >= 0 // not "max"
	}
	// value returns the number after name in a file with a line for each.
	value := func(text, name string) (int64, bool) {
		for line := range strings.Lines(text) {
			if fields := strings.Fields(line); len(fields) > 1 && fields[0] == name {
				return number(fields[1])
			}
		}
		return 0, false
	}
	all, left = math.MaxInt64, math.MaxInt64
	count := func(limit, free int64) { all, left = min(all, limit), min(left, free-min(limit/8, maxSpareMemory)) }

	machine := read("proc/meminfo")
	total, ok1 := value(machine, "MemTotal:")
	available, ok2 := value(machine, "MemAvailable:")
	if ok1 && ok2 {
		count(total<<10, available<<10)
	}
	for line := range strings.Lines(read("proc/self/cgroup")) {
		fields := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(fields) < 3 {
			continue
		}
		mount, limits, usage, files := "sys/fs/cgroup", []string{"memory.max", "memory.high"}, "memory.current", "inactive_file" // version 2
		if fields[1] != "" {
			if !slices.Contains(strings.Split(fields[1], ","), "memory") {
				continue
			}
			mount, limits, usage, files = "sys/fs/cgroup/memory", []string{"memory.limit_in_bytes"}, "memory.usage_in_bytes", "total_inactive_file"
		}
		for dir := slashpath.Clean("/" + fields[2]); ; dir = slashpath.Dir(dir) { // the limits of all groups above count as well
			for _, name := range limits {
				if limit, ok := number(read(mount, dir, name)); ok {
					used, _ := number(read(mount, dir, usage))
					cached, _ := value(read(mount, dir, "memory.stat"), files) // the system frees that when it needs it
					count(limit, limit-used+cached)
				}
			}
			if dir == "/" {
				break
			}
		}
	}
	return all, left
}

// silentMemory returns how many bytes -max-silent-memory stands for.
//
// By default, how much is left decides, see watchMemory, and the limit is only for machines with so much memory that this never happens. It is
// half of the memory, but not so little that sessions would end on small machines although memory is left.
func silentMemory(value, root string) (int64, error) {
	switch value {
	case "auto":
		all, _ := machineMemory(root)
		if all == math.MaxInt64 {
			return defaultSilentMemory, nil
		}
		return max(all/2, minSilentMemory), nil
	case "none":
		return 0, nil
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%q is not auto, none or a number of MB above 0", value)
	}
	return min(n, 1<<40) << 20, nil // nobody has more
}

// ownMemory returns how much memory the process has from the system (all that a limit for the garbage collector counts), and how much of
// it was in use at the end of the last garbage collection.
func ownMemory() (all, used int64) {
	samples := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/unused:bytes"},
		{Name: "/memory/classes/heap/free:bytes"},
		{Name: "/gc/heap/live:bytes"},
	}
	metrics.Read(samples)
	n := func(i int) int64 { return int64(samples[i].Value.Uint64()) }
	all = n(0) - n(1)
	return all, all - n(2) - n(3) - n(4) + n(5)
}

// memoryGoal returns the limit for the garbage collector, and how much too much is in use: more than three quarters of what the process can
// have. Then the collector has to work for the rest too often. left is from machineMemory, and all and used are from ownMemory.
func memoryGoal(left, all, used int64) (limit, tooMuch int64) {
	if left == math.MaxInt64 {
		return left, 0
	}
	most := max(all+left, 0)
	// Even if there is not enough for it, the collector gets more than what is in use. Otherwise it would do nothing but collect.
	return max(most, used+max(used/4, minSpare)), max(used-most/4*3, 0)
}

// watchMemory keeps the system from ending the server when many clients are silent at once, until done is closed. The garbage collector
// otherwise lets the memory grow to twice what is in use, however little the machine has. So this tells it again and again what the process
// can have, which also works for several servers on one machine. If too much of that is really in use, silent sessions end.
func watchMemory(t *sessionTable, root string, done <-chan struct{}) {
	limit := debug.SetMemoryLimit(-1)
	isFixed := os.Getenv("GOMEMLIMIT") != "" // by the user
	check := func() (tooMuch int64) {
		all, used := ownMemory()
		_, left := machineMemory(root)
		if isFixed {
			left = min(left, limit-all)
		}
		goal, tooMuch := memoryGoal(left, all, used)
		if !isFixed && max(goal-limit, limit-goal) > goal/16 { // each change stops the program for a moment
			debug.SetMemoryLimit(goal)
			limit = goal
		}
		return tooMuch
	}
	ticker := time.NewTicker(memoryCheck)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
		case <-done:
			return
		}
		if check() > 0 && t.anySilent() {
			runtime.GC() // the last collection can be from before the end of many sessions
			t.makeRoom(check())
		}
	}
}
