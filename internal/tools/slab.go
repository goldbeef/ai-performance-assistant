package tools

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Kernel memory is invisible in process RSS. Reclaimable slab even counts as
// MemAvailable, so a host whose memory went into millions of dentries looks
// healthy unless someone asks which cache holds it.

type slabCache struct {
	name  string
	bytes int64
	objs  int64
}

// parseSlabinfo reads /proc/slabinfo (version 2.1) and returns the caches,
// largest first. The size is num_slabs x pages per slab, as slabtop shows it.
func parseSlabinfo(s string, pageSize int) []slabCache {
	var out []slabCache
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		// name active_objs num_objs objsize objperslab pagesperslab : tunables a b c : slabdata active_slabs num_slabs sharedavail
		if len(f) < 16 || strings.HasPrefix(f[0], "#") || f[6] != ":" {
			continue
		}
		num, err1 := strconv.ParseInt(f[2], 10, 64)
		objSize, err2 := strconv.ParseInt(f[3], 10, 64)
		pages, err3 := strconv.ParseInt(f[5], 10, 64)
		slabs, err4 := strconv.ParseInt(f[14], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		c := slabCache{name: f[0], objs: num, bytes: num * objSize}
		if err3 == nil && err4 == nil && slabs > 0 {
			c.bytes = slabs * pages * int64(pageSize)
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].bytes > out[j].bytes })
	return out
}

// dentryState is /proc/sys/fs/dentry-state; negative is -1 on kernels
// before 5.0, which do not report it.
type dentryState struct{ total, unused, negative int64 }

func parseDentryState(s string) (dentryState, bool) {
	f := strings.Fields(s)
	if len(f) < 2 {
		return dentryState{}, false
	}
	d := dentryState{negative: -1}
	d.total, _ = strconv.ParseInt(f[0], 10, 64)
	d.unused, _ = strconv.ParseInt(f[1], 10, 64)
	if len(f) >= 5 {
		d.negative, _ = strconv.ParseInt(f[4], 10, 64)
	}
	return d, true
}

// slabAnalysis describes kernel slab memory: its share of RAM, its growth
// over the window (from meminfo before and after), the largest caches and
// the dentry cache, with flagged signals. caches is nil when /proc/slabinfo
// could not be read (it needs root).
func slabAnalysis(before, after map[string]int64, dur int, in slabInputs) string {
	caches, slabErr, dent, haveDent := in.caches, in.err, in.dent, in.haveDent
	var b strings.Builder
	total := before["MemTotal"]
	if total <= 0 {
		return ""
	}
	mem := before
	if after != nil {
		mem = after
	}
	mb := func(kb int64) float64 { return float64(kb) / 1024 }
	pct := func(kb int64) float64 { return float64(kb) * 100 / float64(total) }
	slab, recl, unrecl := mem["Slab"], mem["SReclaimable"], mem["SUnreclaim"]

	b.WriteString("# Kernel slab memory (not in any process's RSS; SReclaimable also counts as MemAvailable)\n")
	fmt.Fprintf(&b, "Slab %.0f MB (%.1f%% of RAM): SReclaimable %.0f MB, SUnreclaim %.0f MB\n", mb(slab), pct(slab), mb(recl), mb(unrecl))
	var growS, growU float64
	grew := after != nil && dur > 0
	if grew {
		growS = mb(after["Slab"]-before["Slab"]) / float64(dur)
		growU = mb(after["SUnreclaim"]-before["SUnreclaim"]) / float64(dur)
		fmt.Fprintf(&b, "Growth over %ds: Slab %+.2f MB/s, SUnreclaim %+.2f MB/s\n", dur, growS, growU)
	}
	switch {
	case slabErr != nil:
		fmt.Fprintf(&b, "Largest caches: /proc/slabinfo not readable (%v; needs root)\n", slabErr)
	case len(caches) > 0:
		b.WriteString("Largest caches (/proc/slabinfo)          MB   %RAM     objects\n")
		for i, c := range caches {
			if i == 5 {
				break
			}
			fmt.Fprintf(&b, "  %-32s %8.1f %6.1f%% %11d\n", c.name, float64(c.bytes)/(1<<20), float64(c.bytes)*100/float64(total*1024), c.objs)
		}
	}
	if haveDent {
		neg := "not reported by this kernel"
		if dent.negative >= 0 {
			neg = strconv.FormatInt(dent.negative, 10)
		}
		fmt.Fprintf(&b, "Dentries (/proc/sys/fs/dentry-state): %d in cache, %d unused, negative (cached lookups of names that do not exist): %s\n", dent.total, dent.unused, neg)
	}

	var sig []string
	add := func(level, format string, args ...any) {
		sig = append(sig, fmt.Sprintf("  - [%s] %s", level, fmt.Sprintf(format, args...)))
	}
	if pct(slab) >= 10 {
		add("warn", "kernel slab holds %.1f%% of RAM (%.0f MB): memory used by the kernel, not by any process; name the cache below and what fills it", pct(slab), mb(slab))
	}
	for _, c := range caches {
		p := float64(c.bytes) * 100 / float64(total*1024)
		if p < 5 {
			break
		}
		add("warn", "slab cache %s alone holds %.1f%% of RAM (%.0f MB, %d objects)", c.name, p, float64(c.bytes)/(1<<20), c.objs)
	}
	if haveDent && dent.negative >= 1000000 {
		add("warn", "%d negative dentries: something looks up millions of file names that do not exist (unique temp names, failed stat/open in a loop, PATH or library searches); they are reclaimable but slow lookups, directory removal and unmount, and shrinking them can stall; failed_lookups shows who", dent.negative)
	}
	if grew && growU >= 1 {
		add("warn", "unreclaimable slab is growing at %.1f MB/s: a possible kernel memory leak (or sockets, page tables, kernel stacks piling up); watch which cache grows", growU)
	} else if grew && growS >= 5 {
		add("info", "slab is growing at %.1f MB/s", growS)
	}
	if len(sig) == 0 {
		add("ok", "kernel slab is small and steady")
	}
	b.WriteString("Signals\n")
	b.WriteString(strings.Join(sig, "\n"))
	b.WriteString("\n")
	return b.String()
}

// slabInputs are what slabAnalysis reads besides meminfo: the slab caches
// (err set when /proc/slabinfo could not be read) and the dentry state.
type slabInputs struct {
	caches   []slabCache
	err      error
	dent     dentryState
	haveDent bool
}

func readSlab(e *Env) slabInputs {
	var in slabInputs
	data, err := os.ReadFile(filepath.Join(e.ProcRoot, "slabinfo"))
	if err == nil {
		in.caches = parseSlabinfo(string(data), os.Getpagesize())
	}
	in.err = err
	if d, derr := os.ReadFile(filepath.Join(e.ProcRoot, "sys", "fs", "dentry-state")); derr == nil {
		in.dent, in.haveDent = parseDentryState(string(d))
	}
	return in
}
