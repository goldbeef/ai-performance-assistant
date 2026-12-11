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

// A cgroup is reported as held at its io.max limit when it moves at least
// this share of the limit, or when its own io.pressure shows tasks stalled
// at least ioPressureWarn % of the time while a limit is set.
const (
	ioLimitNearPct = 80
	ioPressureWarn = 10.0
)

// ioLimit is one io.max line: the limits on one device, -1 for "max".
type ioLimit struct {
	dev                      string // "8:0"
	rbps, wbps, riops, wiops int64
}

type ioCounters struct{ rbytes, wbytes, rios, wios int64 }

type ioCgroup struct {
	limits   []ioLimit
	stat     map[string]ioCounters // by device
	pressure string                // io.pressure contents
}

// parseIOMax parses io.max; devices with every limit at "max" are dropped.
func parseIOMax(data string) []ioLimit {
	var out []ioLimit
	for _, l := range strings.Split(data, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		lim := ioLimit{dev: f[0], rbps: -1, wbps: -1, riops: -1, wiops: -1}
		set := false
		for _, kv := range f[1:] {
			k, v, ok := strings.Cut(kv, "=")
			if !ok || v == "max" {
				continue
			}
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				continue
			}
			switch k {
			case "rbps":
				lim.rbps = n
			case "wbps":
				lim.wbps = n
			case "riops":
				lim.riops = n
			case "wiops":
				lim.wiops = n
			default:
				continue
			}
			set = true
		}
		if set {
			out = append(out, lim)
		}
	}
	return out
}

// parseIOStat parses io.stat ("8:0 rbytes=.. wbytes=.. rios=.. wios=.. ...").
func parseIOStat(data string) map[string]ioCounters {
	out := map[string]ioCounters{}
	for _, l := range strings.Split(data, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		var c ioCounters
		for _, kv := range f[1:] {
			k, v, _ := strings.Cut(kv, "=")
			n, _ := strconv.ParseInt(v, 10, 64)
			switch k {
			case "rbytes":
				c.rbytes = n
			case "wbytes":
				c.wbytes = n
			case "rios":
				c.rios = n
			case "wios":
				c.wios = n
			}
		}
		out[f[0]] = c
	}
	return out
}

// readIOLimited returns the cgroups under root that set io.max, keyed like
// readCPUStats. io.stat and io.pressure count the whole subtree.
func readIOLimited(root string) map[string]ioCgroup {
	out := map[string]ioCgroup{}
	seen := 0
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		if rel != "." && strings.Count(rel, string(filepath.Separator))+1 > throttleMaxDepth {
			return filepath.SkipDir
		}
		if seen++; seen > throttleMaxCgrps {
			return filepath.SkipAll
		}
		data, err := os.ReadFile(filepath.Join(p, "io.max"))
		if err != nil {
			return nil
		}
		lim := parseIOMax(string(data))
		if len(lim) == 0 {
			return nil
		}
		st, _ := os.ReadFile(filepath.Join(p, "io.stat"))
		pr, _ := os.ReadFile(filepath.Join(p, "io.pressure"))
		out["/"+filepath.ToSlash(strings.TrimPrefix(rel, "."))] = ioCgroup{lim, parseIOStat(string(st)), string(pr)}
		return nil
	})
	return out
}

// blockDevName maps "8:0" to "sda" through /sys/dev/block.
func blockDevName(sysRoot, dev string) string {
	if t, err := os.Readlink(filepath.Join(sysRoot, "dev", "block", dev)); err == nil {
		return filepath.Base(t)
	}
	return dev
}

func rateStr(v float64, bytes bool) string {
	if bytes {
		return fmt.Sprintf("%.1f MB/s", v/(1<<20))
	}
	return fmt.Sprintf("%.0f IO/s", v)
}

// ioThrottledCgroups samples io.stat of every cgroup that sets io.max over
// throttleWindow and compares the rates with the limits. A cgroup held at
// its limit is throttled by the block layer above the device: its tasks
// stall (IO PSI) while the disk itself may be idle. Empty without cgroup v2.
func ioThrottledCgroups(ctx context.Context, e *Env) string {
	root := filepath.Join(e.SysRoot, "fs", "cgroup")
	if _, err := os.Stat(filepath.Join(root, "cgroup.controllers")); err != nil {
		return ""
	}
	a := readIOLimited(root)
	if len(a) == 0 {
		return "\n# cgroup IO limits (io.max)\nnone set\n"
	}
	t0 := time.Now()
	select {
	case <-ctx.Done():
		return ""
	case <-time.After(throttleWindow):
	}
	secs := time.Since(t0).Seconds()
	b := readIOLimited(root)

	type line struct {
		path, text string
		warn       bool
		peak       float64
	}
	var lines []line
	for p, c1 := range b {
		c0, ok := a[p]
		if !ok {
			continue
		}
		psome, _ := psiValue(c1.pressure, "some")
		var parts []string
		warn, peak := false, 0.0
		for _, lim := range c1.limits {
			s0, s1 := c0.stat[lim.dev], c1.stat[lim.dev]
			for _, k := range []struct {
				name  string
				limit int64
				d     int64
				bytes bool
			}{
				{"rbps", lim.rbps, s1.rbytes - s0.rbytes, true},
				{"wbps", lim.wbps, s1.wbytes - s0.wbytes, true},
				{"riops", lim.riops, s1.rios - s0.rios, false},
				{"wiops", lim.wiops, s1.wios - s0.wios, false},
			} {
				if k.limit < 0 {
					continue
				}
				rate := float64(k.d) / secs
				share := 0.0
				if k.limit > 0 {
					share = rate * 100 / float64(k.limit)
				}
				if share > peak {
					peak = share
				}
				if share >= ioLimitNearPct {
					warn = true
				}
				parts = append(parts, fmt.Sprintf("%s %s %s limit, moving %s (%.0f%% of it)",
					blockDevName(e.SysRoot, lim.dev), k.name, rateStr(float64(k.limit), k.bytes), rateStr(rate, k.bytes), share))
			}
		}
		if psome >= ioPressureWarn {
			warn = true
		}
		text := fmt.Sprintf("%s: %s; io.pressure some avg10=%.2f%%", p, strings.Join(parts, "; "), psome)
		lines = append(lines, line{p, text, warn, peak})
	}
	sort.Slice(lines, func(i, j int) bool {
		if lines[i].warn != lines[j].warn {
			return lines[i].warn
		}
		return lines[i].peak > lines[j].peak
	})
	var out strings.Builder
	fmt.Fprintf(&out, "\n# cgroup IO limits (io.max), rates over a %.0fs window (io.stat)\n", secs)
	for i, l := range lines {
		if i == 10 {
			fmt.Fprintf(&out, "... %d more\n", len(lines)-10)
			break
		}
		out.WriteString(l.text + "\n")
		if l.warn {
			out.WriteString("  [warn] at or stalled on its io.max limit: the block layer throttles this cgroup's IO above the device, so its tasks wait (IO PSI) even if the disk is idle; compare with device %util in iostat\n")
			if procs := cgroupProcs(e, filepath.Join(root, filepath.FromSlash(l.path)), 5); procs != "" {
				out.WriteString("  processes: " + procs + "\n")
			}
		}
	}
	return out.String()
}
