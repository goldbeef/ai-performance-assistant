package tools

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// waitFn sleeps between counter snapshots; tests replace it.
var waitFn = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// freeMemory runs free -m, analyses the page cache (composition from
// /proc/meminfo, reclaim dynamics from two /proc/vmstat snapshots taken
// dur seconds apart) and appends the raw /proc/meminfo.
func freeMemory(ctx context.Context, e *Env, in Input) (string, error) {
	var b strings.Builder
	out, err := runOne(ctx, e, Command{Names: []string{"free"}, Args: []string{"-m"}, Timeout: 5 * time.Second})
	if err != nil {
		out = fmt.Sprintf("free: %v\n", err)
	}
	b.WriteString(out)

	raw, err := os.ReadFile(filepath.Join(e.ProcRoot, "meminfo"))
	if err != nil {
		return b.String(), err
	}
	mem := parseKV(string(raw))

	vmPath := filepath.Join(e.ProcRoot, "vmstat")
	var before, after, memAfter map[string]int64
	if data, err := os.ReadFile(vmPath); err == nil {
		before = parseKV(string(data))
		start := time.Now()
		if err := waitFn(ctx, time.Duration(in.Duration)*time.Second); err != nil {
			return b.String(), err
		}
		if data, err := os.ReadFile(vmPath); err == nil {
			after = parseKV(string(data))
		}
		if data, err := os.ReadFile(filepath.Join(e.ProcRoot, "meminfo")); err == nil {
			memAfter = parseKV(string(data))
		}
		in.Duration = max(1, int(time.Since(start).Round(time.Second).Seconds()))
	}
	dirty := readDirtyLimits(e.ProcRoot)

	zones, _ := readZoneinfo(filepath.Join(e.ProcRoot, "zoneinfo"))
	psi, _ := os.ReadFile(filepath.Join(e.ProcRoot, "pressure", "memory"))

	b.WriteString("\n")
	b.WriteString(pageCacheAnalysis(mem, before, after, in.Duration, dirty, os.Getpagesize()))
	b.WriteString("\n")
	b.WriteString(directReclaimAnalysis(mem, before, after, in.Duration, zones, string(psi), os.Getpagesize()))
	b.WriteString("\n")
	b.WriteString(slabAnalysis(mem, memAfter, in.Duration, readSlab(e)))
	b.WriteString("\n# /proc/meminfo\n")
	b.Write(raw)
	return b.String(), nil
}

// parseKV parses "Key: 123 kB" (meminfo) and "key 123" (vmstat) lines.
func parseKV(s string) map[string]int64 {
	m := map[string]int64{}
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		if v, err := strconv.ParseInt(f[1], 10, 64); err == nil {
			m[strings.TrimSuffix(f[0], ":")] = v
		}
	}
	return m
}

// dirtyLimits mirrors /proc/sys/vm/dirty_*; *Bytes override *Ratio when non-zero.
type dirtyLimits struct {
	Ratio, BackgroundRatio int64
	Bytes, BackgroundBytes int64
	ok                     bool
}

func readDirtyLimits(procRoot string) dirtyLimits {
	read := func(name string) (int64, bool) {
		data, err := os.ReadFile(filepath.Join(procRoot, "sys", "vm", name))
		if err != nil {
			return 0, false
		}
		v, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
		return v, err == nil
	}
	var d dirtyLimits
	var ok1, ok2 bool
	d.Ratio, ok1 = read("dirty_ratio")
	d.BackgroundRatio, ok2 = read("dirty_background_ratio")
	d.Bytes, _ = read("dirty_bytes")
	d.BackgroundBytes, _ = read("dirty_background_bytes")
	d.ok = ok1 && ok2
	return d
}

// thresholdsKB approximates the kernel's dirty thresholds. The kernel applies
// the ratios to "dirtyable" memory (free + file LRU), which MemFree +
// Active(file) + Inactive(file) approximates.
func (d dirtyLimits) thresholdsKB(dirtyableKB int64) (bg, hard int64) {
	bg = d.BackgroundRatio * dirtyableKB / 100
	if d.BackgroundBytes > 0 {
		bg = d.BackgroundBytes / 1024
	}
	hard = d.Ratio * dirtyableKB / 100
	if d.Bytes > 0 {
		hard = d.Bytes / 1024
	}
	return bg, hard
}

func pageCacheAnalysis(mem, before, after map[string]int64, dur int, dirty dirtyLimits, pageSize int) string {
	var b strings.Builder
	total := mem["MemTotal"]
	if total <= 0 {
		return "# Page cache analysis\n(MemTotal missing from /proc/meminfo)\n"
	}
	mb := func(kb int64) string { return strconv.FormatInt(kb/1024, 10) }
	pct := func(kb, of int64) string {
		if of <= 0 {
			return "-"
		}
		return fmt.Sprintf("%.1f%%", float64(kb)*100/float64(of))
	}

	actF, inactF := mem["Active(file)"], mem["Inactive(file)"]
	fileLRU := actF + inactF
	shmem, cached := mem["Shmem"], mem["Cached"]
	dirtyKB, wbKB := mem["Dirty"], mem["Writeback"]
	avail := mem["MemAvailable"]

	fmt.Fprintf(&b, "# Page cache analysis (from /proc/meminfo; reclaim rates from /proc/vmstat over %ds)\n", dur)
	fmt.Fprintf(&b, "MemTotal %s MB, MemAvailable %s MB (%s), MemFree %s MB\n\n", mb(total), mb(avail), pct(avail, total), mb(mem["MemFree"]))

	b.WriteString("File page cache (file LRU lists)      MB   %RAM  meaning\n")
	fmt.Fprintf(&b, "  Active(file)                  %8s %6s  re-referenced pages; kernel protects them (hot working set)\n", mb(actF), pct(actF, total))
	fmt.Fprintf(&b, "  Inactive(file)                %8s %6s  reclaimed first; clean pages are dropped cheaply\n", mb(inactF), pct(inactF, total))
	ratio := "-"
	if actF > 0 {
		ratio = fmt.Sprintf("%.2f", float64(inactF)/float64(actF))
	}
	fmt.Fprintf(&b, "  total                         %8s %6s  inactive:active = %s\n", mb(fileLRU), pct(fileLRU, total), ratio)

	b.WriteString("Parts of the cache that are not cheap to drop\n")
	fmt.Fprintf(&b, "  Shmem (tmpfs/shm/memfd)       %8s %6s  in \"Cached\"/buff-cache but on the anon LRU; freed only by swap or deleting files (%s of Cached)\n",
		mb(shmem), pct(shmem, total), pct(shmem, cached))
	fmt.Fprintf(&b, "  Dirty + Writeback             %8s %6s  must be written back before it can be reclaimed\n", mb(dirtyKB+wbKB), pct(dirtyKB+wbKB, total))
	fmt.Fprintf(&b, "  Mapped                        %8s %6s  file pages mapped by processes (code, mmap); evicting them causes major faults\n", mb(mem["Mapped"]), pct(mem["Mapped"], total))
	fmt.Fprintf(&b, "  Unevictable (Mlocked)         %8s %6s  (%s MB mlocked)\n", mb(mem["Unevictable"]), pct(mem["Unevictable"], total), mb(mem["Mlocked"]))
	fmt.Fprintf(&b, "Anon for comparison: Active(anon) %s MB, Inactive(anon) %s MB, SwapCached %s MB, swap used %s MB\n",
		mb(mem["Active(anon)"]), mb(mem["Inactive(anon)"]), mb(mem["SwapCached"]), mb(mem["SwapTotal"]-mem["SwapFree"]))

	var bgKB, hardKB int64
	if dirty.ok {
		bgKB, hardKB = dirty.thresholdsKB(mem["MemFree"] + fileLRU)
		fmt.Fprintf(&b, "Dirty thresholds (approx.): background %s MB, throttle %s MB (vm.dirty_background_ratio=%d, vm.dirty_ratio=%d", mb(bgKB), mb(hardKB), dirty.BackgroundRatio, dirty.Ratio)
		if dirty.Bytes > 0 || dirty.BackgroundBytes > 0 {
			fmt.Fprintf(&b, ", dirty_bytes=%d, dirty_background_bytes=%d", dirty.Bytes, dirty.BackgroundBytes)
		}
		b.WriteString(")\n")
	}

	// Reclaim dynamics.
	haveRates := before != nil && after != nil && dur > 0
	rate := func(keys ...string) (float64, bool) {
		for _, k := range keys {
			a, okA := after[k]
			p, okB := before[k]
			if okA && okB {
				return float64(a-p) / float64(dur), true
			}
		}
		return 0, false
	}
	pageMB := float64(pageSize) / (1 << 20)
	var refault, activate, scanK, scanD, stealK, stealD, majflt float64
	if haveRates {
		b.WriteString("\nReclaim activity (per second during the window)\n")
		line := func(label string, v float64, ok bool, pages bool, meaning string) {
			if !ok {
				fmt.Fprintf(&b, "  %-28s %10s  (counter not available on this kernel)\n", label, "-")
				return
			}
			unit := ""
			if pages {
				unit = fmt.Sprintf("  (%.2f MB/s)", v*pageMB)
			}
			fmt.Fprintf(&b, "  %-28s %10.1f%s  %s\n", label, v, unit, meaning)
		}
		var ok bool
		refault, ok = rate("workingset_refault_file", "workingset_refault")
		line("workingset_refault_file", refault, ok, true, "evicted file pages read back soon after; >0 sustained = cache too small (thrashing)")
		activate, ok = rate("workingset_activate_file", "workingset_activate")
		line("workingset_activate_file", activate, ok, true, "refaulted pages that belonged to the working set")
		scanK, ok = rate("pgscan_kswapd")
		line("pgscan_kswapd", scanK, ok, true, "background reclaim scanning (free memory below the low watermark)")
		scanD, ok = rate("pgscan_direct")
		line("pgscan_direct", scanD, ok, true, "direct reclaim: allocating tasks stall to reclaim memory themselves")
		stealK, _ = rate("pgsteal_kswapd")
		stealD, _ = rate("pgsteal_direct")
		line("pgsteal (kswapd + direct)", stealK+stealD, true, true, "pages actually reclaimed")
		if scanK+scanD > 0 {
			fmt.Fprintf(&b, "  %-28s %9.0f%%  reclaimed/scanned; low = reclaim struggles to find freeable pages\n", "reclaim efficiency", (stealK+stealD)*100/(scanK+scanD))
		}
		v, ok := rate("pgactivate")
		line("pgactivate", v, ok, true, "pages promoted inactive -> active")
		v, ok = rate("pgdeactivate")
		line("pgdeactivate", v, ok, true, "pages demoted active -> inactive (kernel refilling the inactive list)")
		majflt, ok = rate("pgmajfault")
		line("pgmajfault", majflt, ok, false, "major page faults (page had to be read from disk)")
	} else {
		b.WriteString("\n(/proc/vmstat unavailable: reclaim rates not measured)\n")
	}

	// Signals.
	var sig []string
	add := func(level, format string, args ...any) {
		sig = append(sig, fmt.Sprintf("  - [%s] %s", level, fmt.Sprintf(format, args...)))
	}
	availPct := float64(avail) * 100 / float64(total)
	filePct := float64(fileLRU) * 100 / float64(total)
	if haveRates {
		// Refault counters include cgroup-level thrashing; with plenty of
		// host memory available, a memory-limited cgroup is the likely cause.
		cgroupHint := ""
		if availPct >= 20 {
			cgroupHint = fmt.Sprintf("; MemAvailable is still %.0f%%, so this is probably inside a memory-limited cgroup (check process_info: memory.events high/max, memory.current vs memory.max)", availPct)
		}
		switch {
		case refault >= 100:
			add("warn", "page-cache thrashing: %.0f file pages/s are refaulted (evicted, then needed again); the working set does not fit in the cache, expect extra read IO and latency%s", refault, cgroupHint)
		case refault > 0:
			add("info", "some refaults (%.1f pages/s): parts of the cache are evicted and re-read%s", refault, cgroupHint)
		}
		if scanD > 0 {
			add("warn", "direct reclaim is running (%.0f pages/s scanned); see the direct reclaim analysis below", scanD)
		}
		if scanK > 0 && scanD == 0 {
			add("info", "kswapd is reclaiming in the background (%.0f pages/s scanned); free memory hit the low watermark", scanK)
		}
		if scanK+scanD > 0 && actF > 0 && inactF*3 < actF {
			add("warn", "inactive file list is small (inactive:active = %s) while reclaim is running: reclaim will start evicting hot (active) pages", ratio)
		}
	}
	if filePct < 5 && availPct < 10 {
		add("warn", "file cache squeezed to %.1f%% of RAM with MemAvailable at %.1f%%: little left to reclaim, reads go to disk", filePct, availPct)
	}
	if cached > 0 && shmem*4 > cached && shmem*100 > total*5 {
		add("info", "Shmem is %s of Cached (%s MB): that part of buff/cache is tmpfs/shared memory and cannot be dropped; trust MemAvailable, not free's buff/cache", pct(shmem, cached), mb(shmem))
	}
	// A throttle threshold under 1% of RAM is a misconfiguration: the default
	// vm.dirty_ratio=20 allows a fifth of dirtyable memory. Dirty+Writeback
	// swings around such a small limit, so a snapshot cannot tell how often
	// writers hit it: always warn.
	if dirty.ok && hardKB > 0 && hardKB*100 < total {
		add("warn", "the dirty throttle threshold is only %s MB (%s of RAM; the default vm.dirty_ratio=20 would allow about %s MB): buffered writers are throttled in balance_dirty_pages almost at once and wait (IO PSI, off-CPU in balance_dirty_pages) although memory is free. The vm.dirty_* setting is the cause of such write stalls, not the disk; raise vm.dirty_bytes or go back to vm.dirty_ratio",
			mb(hardKB), pct(hardKB, total), mb(20*(mem["MemFree"]+fileLRU)/100))
	}
	if dirty.ok && hardKB > 0 {
		switch {
		case dirtyKB+wbKB >= hardKB*8/10:
			add("warn", "dirty+writeback (%s MB) is near the throttle threshold (%s MB): writers will be blocked in balance_dirty_pages", mb(dirtyKB+wbKB), mb(hardKB))
		case dirtyKB >= bgKB && bgKB > 0:
			add("info", "dirty pages (%s MB) are above the background threshold (%s MB): background writeback is running", mb(dirtyKB), mb(bgKB))
		}
	}
	if len(sig) == 0 {
		if haveRates {
			add("ok", "no reclaim, refault or dirty-page pressure; the page cache is just using otherwise idle memory")
		} else {
			add("ok", "no pressure visible in /proc/meminfo (reclaim rates not measured)")
		}
	}
	b.WriteString("\nSignals\n")
	b.WriteString(strings.Join(sig, "\n"))
	b.WriteString("\n")
	return b.String()
}

// zone is one memory zone from /proc/zoneinfo, in pages.
type zone struct {
	Node                          string
	Name                          string
	Free, Min, Low, High, Managed int64
}

func readZoneinfo(path string) ([]zone, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseZoneinfo(string(data)), nil
}

// parseZoneinfo keeps zones that manage memory.
func parseZoneinfo(s string) []zone {
	var zones []zone
	var cur *zone
	flush := func() {
		if cur != nil && cur.Managed > 0 {
			zones = append(zones, *cur)
		}
	}
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		if f[0] == "Node" && len(f) >= 4 { // "Node 0, zone   Normal"
			flush()
			cur = &zone{Node: strings.TrimSuffix(f[1], ","), Name: f[3]}
			continue
		}
		if cur == nil {
			continue
		}
		val := func(i int) int64 {
			if len(f) <= i {
				return 0
			}
			v, _ := strconv.ParseInt(f[i], 10, 64)
			return v
		}
		switch {
		case f[0] == "pages" && len(f) >= 3 && f[1] == "free":
			cur.Free = val(2)
		case f[0] == "min":
			cur.Min = val(1)
		case f[0] == "low":
			cur.Low = val(1)
		case f[0] == "high":
			cur.High = val(1)
		case f[0] == "managed":
			cur.Managed = val(1)
		}
	}
	flush()
	return zones
}

// psiValue extracts avg10 for "some" or "full" from /proc/pressure/memory.
func psiValue(psi, kind string) (float64, bool) {
	for _, line := range strings.Split(psi, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != kind {
			continue
		}
		for _, kv := range f[1:] {
			if v, ok := strings.CutPrefix(kv, "avg10="); ok {
				x, err := strconv.ParseFloat(v, 64)
				return x, err == nil
			}
		}
	}
	return 0, false
}

func sumPrefix(m map[string]int64, prefix string) (int64, bool) {
	var total int64
	found := false
	for k, v := range m {
		if strings.HasPrefix(k, prefix) {
			total += v
			found = true
		}
	}
	return total, found
}

// directReclaimAnalysis explains whether allocating tasks are stalling in
// reclaim: counters over the window and since boot, memory PSI, and zone
// free pages against the min/low/high watermarks.
func directReclaimAnalysis(mem, before, after map[string]int64, dur int, zones []zone, psi string, pageSize int) string {
	var b strings.Builder
	b.WriteString("# Direct reclaim analysis\n")
	b.WriteString("When free memory drops below a zone's low watermark, kswapd reclaims in the background. Below the min\n" +
		"watermark, the allocating task must reclaim (and possibly compact) memory itself before it can continue:\n" +
		"that wait is direct reclaim, and it shows up as latency in whatever the task was doing.\n" +
		"Note: these system-wide counters exclude reclaim forced by cgroup limits (memory.high/max). For containers,\n" +
		"check process_info (cgroup memory.events high/max, memory.pressure) or trace it with direct_reclaim.\n")
	pageMB := float64(pageSize) / (1 << 20)
	haveRates := before != nil && after != nil && dur > 0

	delta := func(get func(map[string]int64) (int64, bool)) (float64, bool) {
		a, okA := get(after)
		p, okB := get(before)
		if !okA || !okB {
			return 0, false
		}
		return float64(a-p) / float64(dur), true
	}
	key := func(k string) func(map[string]int64) (int64, bool) {
		return func(m map[string]int64) (int64, bool) { v, ok := m[k]; return v, ok }
	}
	allocstall := func(m map[string]int64) (int64, bool) { return sumPrefix(m, "allocstall") }

	var stall, scan, steal, throttle, cStall, cFail, cSuccess float64
	var okStall, okScan, okCompact bool
	if haveRates {
		stall, okStall = delta(allocstall)
		scan, okScan = delta(key("pgscan_direct"))
		steal, _ = delta(key("pgsteal_direct"))
		throttle, _ = delta(key("pgscan_direct_throttle"))
		cStall, okCompact = delta(key("compact_stall"))
		cFail, _ = delta(key("compact_fail"))
		cSuccess, _ = delta(key("compact_success"))

		fmt.Fprintf(&b, "\nDuring the %ds window (per second)\n", dur)
		row := func(label string, v float64, ok bool, extra, meaning string) {
			if !ok {
				fmt.Fprintf(&b, "  %-26s %10s  (counter not available on this kernel)\n", label, "-")
				return
			}
			fmt.Fprintf(&b, "  %-26s %10.1f%s  %s\n", label, v, extra, meaning)
		}
		row("allocstall (all zones)", stall, okStall, "", "times a task entered direct reclaim")
		row("pgscan_direct", scan, okScan, fmt.Sprintf("  (%.2f MB/s)", scan*pageMB), "pages scanned by stalled tasks")
		row("pgsteal_direct", steal, okScan, fmt.Sprintf("  (%.2f MB/s)", steal*pageMB), "pages they actually freed")
		if scan > 0 {
			fmt.Fprintf(&b, "  %-26s %9.0f%%  freed/scanned; low = each stall scans a lot to free little (longer stalls)\n", "direct reclaim efficiency", steal*100/scan)
		}
		row("pgscan_direct_throttle", throttle, okScan, "", "tasks throttled because too many were reclaiming at once")
		row("compact_stall", cStall, okCompact, "", "direct compaction: task needed a high-order (contiguous) block and compacted memory itself")
		row("compact_success / fail", cSuccess, okCompact, fmt.Sprintf(" / %.1f", cFail), "outcome of those compactions")
	} else {
		b.WriteString("\n(/proc/vmstat unavailable: rates not measured)\n")
	}

	// Since-boot totals catch intermittent stalls the window missed.
	totalStall, _ := allocstall(after)
	if after == nil {
		totalStall, _ = allocstall(before)
	}
	src := after
	if src == nil {
		src = before
	}
	if src != nil {
		fmt.Fprintf(&b, "Since boot: allocstall %d, pgscan_direct %d, pgsteal_direct %d, compact_stall %d (compact_fail %d)\n",
			totalStall, src["pgscan_direct"], src["pgsteal_direct"], src["compact_stall"], src["compact_fail"])
	}

	someAvg, okSome := psiValue(psi, "some")
	fullAvg, okFull := psiValue(psi, "full")
	if okSome {
		fmt.Fprintf(&b, "Memory PSI avg10: some %.2f%%, full %.2f%%  (share of time tasks were stalled on memory: reclaim, swap-in, refaults)\n", someAvg, fullAvg)
	}

	// Zone watermarks.
	var nodeFree, nodeMin, nodeLow = map[string]int64{}, map[string]int64{}, map[string]int64{}
	var lowZones []string
	if len(zones) > 0 {
		b.WriteString("Zone free pages vs. watermarks (MB)\n")
		mbp := func(p int64) string { return fmt.Sprintf("%.0f", float64(p)*pageMB) }
		for _, z := range zones {
			status := "ok (above high)"
			switch {
			case z.Free < z.Min:
				status = "BELOW MIN: allocations from this zone enter direct reclaim"
			case z.Free < z.Low:
				status = "below low: kswapd woken for this zone"
			case z.Free < z.High:
				status = "between low and high: kswapd may still be reclaiming"
			}
			fmt.Fprintf(&b, "  node %s %-8s free %7s  min %6s  low %6s  high %6s  managed %7s  %s\n",
				z.Node, z.Name, mbp(z.Free), mbp(z.Min), mbp(z.Low), mbp(z.High), mbp(z.Managed), status)
			nodeFree[z.Node] += z.Free
			nodeMin[z.Node] += z.Min
			nodeLow[z.Node] += z.Low
			if z.Free < z.Low {
				lowZones = append(lowZones, "node "+z.Node+" "+z.Name)
			}
		}
	}

	// Signals.
	var sig []string
	add := func(level, format string, args ...any) {
		sig = append(sig, fmt.Sprintf("  - [%s] %s", level, fmt.Sprintf(format, args...)))
	}
	if haveRates && (stall > 0 || scan > 0) {
		add("warn", "direct reclaim during the window: %.1f stalls/s, %.0f pages/s scanned. Tasks allocating memory are blocked; this adds latency (use the direct_reclaim tool to see which processes and for how long)", stall, scan)
		if scan > 0 && steal*10 < scan {
			msg := "direct reclaim is inefficient (%.0f%% of scanned pages freed): stalls are long"
			if mem["SwapTotal"] == 0 {
				msg += "; there is no swap, so anonymous memory cannot be reclaimed and only the file cache is available"
			}
			add("warn", msg, steal*100/scan)
		}
	}
	if haveRates && throttle > 0 {
		add("warn", "reclaim throttling (%.1f/s): so many tasks are reclaiming that the kernel makes some of them sleep", throttle)
	}
	if haveRates && cStall > 0 {
		if cFail > cSuccess {
			add("warn", "direct compaction is mostly failing (%.1f stalls/s, %.1f fail vs %.1f success): memory is fragmented and high-order allocations (THP, large network buffers, kernel stacks) stall", cStall, cFail, cSuccess)
		} else {
			add("info", "direct compaction (%.1f stalls/s): high-order allocations are compacting memory synchronously", cStall)
		}
	}
	if haveRates && stall == 0 && scan == 0 && totalStall > 0 {
		add("info", "no direct reclaim in the window, but %d allocation stalls since boot: stalls may be intermittent; use a longer window or the direct_reclaim tool while the problem happens", totalStall)
	}
	if okFull && fullAvg >= 1 {
		add("warn", "memory PSI full avg10 = %.2f%%: at times all non-idle tasks were stalled on memory at once", fullAvg)
	} else if okSome && someAvg >= 5 {
		add("info", "memory PSI some avg10 = %.2f%%: some tasks are regularly stalled on memory", someAvg)
	}
	for n := range nodeFree {
		switch {
		case nodeFree[n] < nodeMin[n]:
			add("warn", "node %s total free memory is below the min watermark: allocations go straight to direct reclaim", n)
		case nodeFree[n] < nodeLow[n]:
			add("info", "node %s total free memory is below the low watermark: kswapd should be reclaiming", n)
		}
	}
	var fallback []string
	for _, z := range lowZones {
		if n := strings.Fields(z)[1]; nodeFree[n] >= nodeLow[n] {
			fallback = append(fallback, z)
		}
	}
	if len(fallback) > 0 {
		add("info", "%s below the low watermark, but the node as a whole has free memory; allocations fall back to other zones, so this alone does not cause stalls", strings.Join(fallback, ", "))
	}
	if len(sig) == 0 {
		add("ok", "no global direct reclaim, compaction stalls or memory pressure (cgroup-limit reclaim is not counted here)")
	}
	b.WriteString("Signals\n")
	b.WriteString(strings.Join(sig, "\n"))
	b.WriteString("\n")
	return b.String()
}
