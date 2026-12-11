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

// A process is listed when its open fds reach fdNearPct % of its soft
// RLIMIT_NOFILE. fdMinFDSize skips reading limits for processes whose fd
// table is still the default size: FDSize (the table capacity, a power of
// two from 64 up) is always at least the number of open fds.
const (
	fdNearPct     = 80
	fdMinFDSize   = 256
	fdMaxProcs    = 20000
	fdMaxTargets  = 20000
	fileNrWarnPct = 80
)

type fdProc struct {
	pid, comm string
	fds, soft int64
	hard      string
	rate      float64
}

// statusField returns a numeric field of /proc/PID/status ("FDSize").
func statusField(status, key string) (int64, bool) {
	for _, l := range strings.Split(status, "\n") {
		if v, ok := strings.CutPrefix(l, key+":"); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}

// nofileLimit parses the "Max open files" line of /proc/PID/limits: the
// soft limit (-1 for unlimited) and the hard limit as written.
func nofileLimit(limits string) (int64, string, bool) {
	for _, l := range strings.Split(limits, "\n") {
		if !strings.HasPrefix(l, "Max open files") {
			continue
		}
		f := strings.Fields(strings.TrimPrefix(l, "Max open files"))
		if len(f) < 2 {
			return 0, "", false
		}
		if f[0] == "unlimited" {
			return -1, f[1], true
		}
		n, err := strconv.ParseInt(f[0], 10, 64)
		return n, f[1], err == nil
	}
	return 0, "", false
}

func countFDs(procRoot, pid string) (int64, bool) {
	d, err := os.Open(filepath.Join(procRoot, pid, "fd"))
	if err != nil {
		return 0, false
	}
	defer d.Close()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return 0, false
	}
	return int64(len(names)), true
}

// fdCandidates returns the processes at or near their open-file limit.
func fdCandidates(procRoot string) map[string]*fdProc {
	out := map[string]*fdProc{}
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return out
	}
	seen := 0
	for _, ent := range ents {
		pid := ent.Name()
		if pid[0] < '0' || pid[0] > '9' {
			continue
		}
		if seen++; seen > fdMaxProcs {
			break
		}
		status, err := os.ReadFile(filepath.Join(procRoot, pid, "status"))
		if err != nil {
			continue
		}
		size, ok := statusField(string(status), "FDSize")
		if !ok || size < fdMinFDSize {
			continue
		}
		limits, err := os.ReadFile(filepath.Join(procRoot, pid, "limits"))
		if err != nil {
			continue
		}
		soft, hard, ok := nofileLimit(string(limits))
		if !ok || soft <= 0 || size*100 < soft*fdNearPct {
			continue
		}
		n, ok := countFDs(procRoot, pid)
		if !ok || n*100 < soft*fdNearPct {
			continue
		}
		comm, _ := os.ReadFile(filepath.Join(procRoot, pid, "comm"))
		out[pid] = &fdProc{pid: pid, comm: strings.TrimSpace(string(comm)), fds: n, soft: soft, hard: hard}
	}
	return out
}

// fdTargets groups what a process's fds point to: files by path, sockets,
// pipes and anon inodes by kind. It returns the top n groups.
func fdTargets(procRoot, pid string, n int) string {
	dir := filepath.Join(procRoot, pid, "fd")
	d, err := os.Open(dir)
	if err != nil {
		return ""
	}
	names, err := d.Readdirnames(fdMaxTargets)
	d.Close()
	if err != nil && len(names) == 0 {
		return ""
	}
	count := map[string]int{}
	for _, name := range names {
		t, err := os.Readlink(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		switch {
		case strings.HasPrefix(t, "socket:"):
			t = "socket"
		case strings.HasPrefix(t, "pipe:"):
			t = "pipe"
		case strings.HasPrefix(t, "anon_inode:"):
			t = strings.Trim(strings.TrimPrefix(t, "anon_inode:"), "[]")
			t = "anon_inode:" + t
		}
		count[t]++
	}
	type kv struct {
		k string
		v int
	}
	var all []kv
	for k, v := range count {
		all = append(all, kv{k, v})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].v != all[j].v {
			return all[i].v > all[j].v
		}
		return all[i].k < all[j].k
	})
	var parts []string
	for i, x := range all {
		if i == n {
			parts = append(parts, fmt.Sprintf("... %d more kinds", len(all)-n))
			break
		}
		parts = append(parts, fmt.Sprintf("%d × %s", x.v, x.k))
	}
	note := ""
	if len(names) >= fdMaxTargets {
		note = fmt.Sprintf(" (first %d fds only)", fdMaxTargets)
	}
	return strings.Join(parts, ", ") + note
}

// fileNr describes /proc/sys/fs/file-nr: open file handles host-wide
// against fs.file-max.
func fileNr(procRoot string) string {
	data, err := os.ReadFile(filepath.Join(procRoot, "sys", "fs", "file-nr"))
	if err != nil {
		return ""
	}
	f := strings.Fields(string(data))
	if len(f) != 3 {
		return ""
	}
	used, _ := strconv.ParseInt(f[0], 10, 64)
	max, _ := strconv.ParseInt(f[2], 10, 64)
	if max <= 0 {
		return ""
	}
	// float: fs.file-max defaults to 2^63-1 on recent kernels.
	pct := float64(used) * 100 / float64(max)
	s := fmt.Sprintf("host-wide: %d file handles open of fs.file-max %d (%.1f%%)\n", used, max, pct)
	if pct >= fileNrWarnPct {
		s += "  [warn] near fs.file-max: any process may fail to open files (ENFILE)\n"
	}
	return s
}

// fdLimitProcs lists the processes whose open fds are at least fdNearPct %
// of their soft RLIMIT_NOFILE, with how fast the count grew over
// throttleWindow and what the fds point to. At the limit every open(),
// socket() or accept() fails with EMFILE, which shows in no CPU, memory or
// IO metric.
func fdLimitProcs(ctx context.Context, e *Env) string {
	a := fdCandidates(e.ProcRoot)
	t0 := time.Now()
	select {
	case <-ctx.Done():
		return ""
	case <-time.After(throttleWindow):
	}
	secs := time.Since(t0).Seconds()
	var hits []*fdProc
	for pid, p := range a {
		if n, ok := countFDs(e.ProcRoot, pid); ok {
			p.rate = float64(n-p.fds) / secs
			p.fds = n
		}
		hits = append(hits, p)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "\n# Processes near their open-file limit (open fds >= %d%% of soft RLIMIT_NOFILE; growth over %.0fs)\n", fdNearPct, secs)
	out.WriteString(fileNr(e.ProcRoot))
	if len(hits) == 0 {
		out.WriteString("none\n")
		return out.String()
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].fds*1000/hits[i].soft > hits[j].fds*1000/hits[j].soft })
	for i, p := range hits {
		if i == 10 {
			fmt.Fprintf(&out, "... %d more\n", len(hits)-10)
			break
		}
		growth := "no growth in the window"
		if p.rate > 0 {
			growth = fmt.Sprintf("growing %.0f fds/s", p.rate)
		}
		state := "near the limit"
		if p.fds >= p.soft {
			state = "AT the limit: further open/socket/accept calls fail with EMFILE (Too many open files)"
		}
		fmt.Fprintf(&out, "%s(%s): %d open fds, soft limit %d (hard %s), %.0f%%, %s; %s\n",
			p.comm, p.pid, p.fds, p.soft, p.hard, float64(p.fds)*100/float64(p.soft), growth, state)
		out.WriteString("  [warn] a process at RLIMIT_NOFILE fails to open files or accept connections although CPU, memory and IO look idle; a steady climb, or one target repeated many times, points to a descriptor leak\n")
		if t := fdTargets(e.ProcRoot, p.pid, 5); t != "" {
			out.WriteString("  fds point to: " + t + "\n")
		}
	}
	return out.String()
}
