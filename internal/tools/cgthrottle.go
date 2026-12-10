package tools

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// throttleWindow is how long system_overview samples cgroup cpu.stat. A
// variable so tests need not wait.
var throttleWindow = time.Second

// cgroups beyond this depth or count are not scanned: the scan must stay
// cheap on hosts with thousands of containers.
const (
	throttleMaxDepth = 6
	throttleMaxCgrps = 5000
)

type cpuStat struct{ throttled, throttledUsec, usageUsec int64 }

// readCPUStats returns cpu.stat for every cgroup v2 directory under root,
// keyed by path relative to root ("/" for the root itself).
func readCPUStats(root string) map[string]cpuStat {
	out := map[string]cpuStat{}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		if rel != "." && strings.Count(rel, string(filepath.Separator))+1 > throttleMaxDepth {
			return filepath.SkipDir
		}
		if len(out) >= throttleMaxCgrps {
			return filepath.SkipAll
		}
		data, err := os.ReadFile(filepath.Join(p, "cpu.stat"))
		if err != nil {
			return nil
		}
		var s cpuStat
		for _, l := range strings.Split(string(data), "\n") {
			f := strings.Fields(l)
			if len(f) != 2 {
				continue
			}
			v, _ := strconv.ParseInt(f[1], 10, 64)
			switch f[0] {
			case "nr_throttled":
				s.throttled = v
			case "throttled_usec":
				s.throttledUsec = v
			case "usage_usec":
				s.usageUsec = v
			}
		}
		out["/"+filepath.ToSlash(strings.TrimPrefix(rel, "."))] = s
		return nil
	})
	return out
}

// throttledCgroups samples cpu.stat of every cgroup over throttleWindow and
// describes those whose nr_throttled grew: their quota, CPU used, time spent
// throttled and the processes in them. Empty when cgroup v2 is absent.
func throttledCgroups(ctx context.Context, e *Env) string {
	root := filepath.Join(e.SysRoot, "fs", "cgroup")
	if _, err := os.Stat(filepath.Join(root, "cgroup.controllers")); err != nil {
		return ""
	}
	a := readCPUStats(root)
	t0 := time.Now()
	select {
	case <-ctx.Done():
		return ""
	case <-time.After(throttleWindow):
	}
	secs := time.Since(t0).Seconds()
	b := readCPUStats(root)

	type hit struct {
		path            string
		periods         int64
		usedPct, thrPct float64
	}
	var hits []hit
	for p, s1 := range b {
		s0, ok := a[p]
		if !ok || s1.throttled <= s0.throttled {
			continue
		}
		hits = append(hits, hit{p, s1.throttled - s0.throttled,
			float64(s1.usageUsec-s0.usageUsec) / 1e4 / secs,
			float64(s1.throttledUsec-s0.throttledUsec) / 1e4 / secs})
	}
	var out strings.Builder
	fmt.Fprintf(&out, "\n# cgroups throttled by their CPU quota in a %.0fs window (cpu.stat nr_throttled growth)\n", secs)
	if len(hits) == 0 {
		out.WriteString("none\n")
		return out.String()
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].thrPct > hits[j].thrPct })
	for i, h := range hits {
		if i == 10 {
			fmt.Fprintf(&out, "... %d more\n", len(hits)-10)
			break
		}
		dir := filepath.Join(root, filepath.FromSlash(h.path))
		max, _ := os.ReadFile(filepath.Join(dir, "cpu.max"))
		fmt.Fprintf(&out, "%s: cpu.max %q, throttled in %d periods, CPU used %.0f%% of one CPU, throttled time %.0f%% of the window (summed over CPUs)\n",
			h.path, strings.TrimSpace(string(max)), h.periods, h.usedPct, h.thrPct)
		if procs := cgroupProcs(e, dir, 5); procs != "" {
			out.WriteString("  processes: " + procs + "\n")
		}
	}
	return out.String()
}

// cgroupProcs lists up to n "comm(pid)" of the processes in a cgroup and its
// descendants (the quota applies to all of them).
func cgroupProcs(e *Env, dir string, n int) string {
	var names []string
	total := 0
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(filepath.Join(p, "cgroup.procs"))
		if err != nil {
			return nil
		}
		for _, pid := range strings.Fields(string(data)) {
			total++
			if len(names) < n {
				comm, _ := os.ReadFile(filepath.Join(e.ProcRoot, pid, "comm"))
				names = append(names, fmt.Sprintf("%s(%s)", strings.TrimSpace(string(comm)), pid))
			}
		}
		return nil
	})
	if total > len(names) {
		names = append(names, fmt.Sprintf("... %d in all", total))
	}
	return strings.Join(names, " ")
}
