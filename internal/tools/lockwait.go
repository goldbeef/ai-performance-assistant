package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Lock contention leaves no trace in host-wide utilisation: the waiting
// threads sleep in futex_wait, CPUs are idle and PSI stays at zero. What
// tells a contended lock from an idle thread pool, whose threads also sleep
// on futexes, is the handoff rate: a contended lock passes from thread to
// thread hundreds of times a second, so its waiters keep switching out
// voluntarily, while an idle pool hardly switches at all.
const (
	lockMinThreads  = 4     // processes with fewer threads are not read at all
	lockMinSwitches = 100   // voluntary context switches/s, summed over threads
	lockMaxThreads  = 10000 // stop reading status files after this many threads
	// At least 3/4 of the threads must wait on a futex: a Go or Java runtime
	// doing ordinary work parks about half its threads there.
	lockMinFutexPct = 75
)

// threadSwitches holds the voluntary context switch count of each thread of
// a process, keyed by tid.
type threadSwitches map[string]int64

// readThreadSwitches reads voluntary_ctxt_switches of every thread of every
// process with at least lockMinThreads threads, up to lockMaxThreads threads
// in all. Listing a task directory is nearly free, so small processes cost
// nothing; truncated reports that the cap was hit.
func readThreadSwitches(procRoot string) (out map[string]threadSwitches, truncated bool) {
	out = map[string]threadSwitches{}
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return out, false
	}
	n := 0
	self := strconv.Itoa(os.Getpid())
	for _, ent := range ents {
		pid := ent.Name()
		if pid[0] < '0' || pid[0] > '9' || pid == self {
			continue // perfdiag itself: its runtime parks threads while tools run
		}
		tids, err := os.ReadDir(filepath.Join(procRoot, pid, "task"))
		if err != nil || len(tids) < lockMinThreads {
			continue
		}
		if n+len(tids) > lockMaxThreads {
			truncated = true
			continue
		}
		n += len(tids)
		ts := threadSwitches{}
		for _, t := range tids {
			if v, ok := voluntarySwitches(filepath.Join(procRoot, pid, "task", t.Name(), "status")); ok {
				ts[t.Name()] = v
			}
		}
		out[pid] = ts
	}
	return out, truncated
}

func voluntarySwitches(statusPath string) (int64, bool) {
	data, err := os.ReadFile(statusPath)
	if err != nil {
		return 0, false
	}
	const key = "voluntary_ctxt_switches:"
	i := strings.Index(string(data), "\n"+key)
	if i < 0 {
		return 0, false
	}
	rest := string(data[i+1+len(key):])
	if j := strings.IndexByte(rest, '\n'); j >= 0 {
		rest = rest[:j]
	}
	v, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64)
	return v, err == nil
}

// lockWaiters samples thread context switches over throttleWindow and lists
// processes whose threads mostly wait on a futex while switching often: lock
// contention candidates, with what the other threads are doing (wchan).
// wchan is read only for processes that pass the switch-rate threshold.
func lockWaiters(ctx context.Context, e *Env) string {
	a, trunc := readThreadSwitches(e.ProcRoot)
	t0 := time.Now()
	select {
	case <-ctx.Done():
		return ""
	case <-time.After(throttleWindow):
	}
	secs := time.Since(t0).Seconds()
	b, trunc2 := readThreadSwitches(e.ProcRoot)

	type hit struct {
		pid, comm      string
		threads, futex int
		rate           float64
		others         map[string]int
	}
	var hits []hit
	for pid, s1 := range b {
		s0, ok := a[pid]
		if !ok {
			continue
		}
		var d int64
		for tid, v := range s1 {
			if v0, ok := s0[tid]; ok && v > v0 {
				d += v - v0
			}
		}
		rate := float64(d) / secs
		if rate < lockMinSwitches {
			continue
		}
		h := hit{pid: pid, threads: len(s1), rate: rate, others: map[string]int{}}
		for tid := range s1 {
			w, _ := os.ReadFile(filepath.Join(e.ProcRoot, pid, "task", tid, "wchan"))
			switch ws := strings.TrimSpace(string(w)); {
			case strings.Contains(ws, "futex"):
				h.futex++
			case ws == "" || ws == "0":
				h.others["running"]++
			default:
				h.others[ws]++
			}
		}
		if h.futex*100 < h.threads*lockMinFutexPct {
			continue
		}
		comm, _ := os.ReadFile(filepath.Join(e.ProcRoot, pid, "comm"))
		h.comm = strings.TrimSpace(string(comm))
		hits = append(hits, h)
	}

	var out strings.Builder
	fmt.Fprintf(&out, "\n# Processes whose threads queue on futexes in a %.0fs window (lock contention candidates: >= %d%% of threads in futex wait, >= %d voluntary switches/s; idle thread pools hardly switch)\n", secs, lockMinFutexPct, lockMinSwitches)
	if trunc || trunc2 {
		fmt.Fprintf(&out, "(scan stopped at %d threads: processes beyond it were not checked)\n", lockMaxThreads)
	}
	if len(hits) == 0 {
		out.WriteString("none\n")
		return out.String()
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].rate > hits[j].rate })
	for i, h := range hits {
		if i == 5 {
			fmt.Fprintf(&out, "... %d more\n", len(hits)-5)
			break
		}
		fmt.Fprintf(&out, "%s(%s): %d threads, %d waiting on a futex, %.0f voluntary context switches/s", h.comm, h.pid, h.threads, h.futex, h.rate)
		if len(h.others) > 0 {
			var ws []string
			for w, n := range h.others {
				ws = append(ws, fmt.Sprintf("%d %s", n, w))
			}
			sort.Strings(ws)
			out.WriteString("; other threads: " + strings.Join(ws, ", "))
		}
		out.WriteString("\n")
	}
	return out.String()
}
