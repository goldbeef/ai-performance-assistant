package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// reclaimProbe is one optional tracepoint group of the direct_reclaim tool.
type reclaimProbe struct {
	event  string // tracefs path under events/
	title  string
	script string // bpftrace fragment; %[1]s = pid filter
}

var reclaimProbes = []reclaimProbe{
	{
		event: "vmscan/mm_vmscan_direct_reclaim_begin",
		title: "direct reclaim (global: free memory below the min watermark)",
		script: `tracepoint:vmscan:mm_vmscan_direct_reclaim_begin %[1]s{ @dr_start[tid] = nsecs; @direct_order[args->order] = count(); }
tracepoint:vmscan:mm_vmscan_direct_reclaim_end {
  $s = @dr_start[tid];
  if ($s) {
    $us = (nsecs - $s) / 1000;
    @direct_latency_us = hist($us);
    @direct_total_us[comm, pid] = sum($us);
    @direct_max_us[comm, pid] = max($us);
    @direct_count[comm, pid] = count();
    @direct_pages[comm, pid] = sum(args->nr_reclaimed);
    delete(@dr_start[tid]);
  }
}
`,
	},
	{
		event: "vmscan/mm_vmscan_memcg_reclaim_begin",
		title: "memcg reclaim (a cgroup hit memory.high or memory.max)",
		script: `tracepoint:vmscan:mm_vmscan_memcg_reclaim_begin %[1]s{ @mr_start[tid] = nsecs; }
tracepoint:vmscan:mm_vmscan_memcg_reclaim_end {
  $s = @mr_start[tid];
  if ($s) {
    $us = (nsecs - $s) / 1000;
    @memcg_latency_us = hist($us);
    @memcg_total_us[comm, pid] = sum($us);
    @memcg_max_us[comm, pid] = max($us);
    @memcg_count[comm, pid] = count();
    @memcg_pages[comm, pid] = sum(args->nr_reclaimed);
    delete(@mr_start[tid]);
  }
}
`,
	},
	{
		event: "compaction/mm_compaction_try_to_compact_pages",
		title: "direct compaction (a high-order allocation compacting memory itself)",
		script: `tracepoint:compaction:mm_compaction_try_to_compact_pages %[1]s{ @compact_count[comm, pid] = count(); @compact_order[args->order] = count(); }
`,
	},
	{
		event: "vmscan/mm_vmscan_throttled",
		title: "reclaim throttling (tasks put to sleep because reclaim is not making progress)",
		script: `tracepoint:vmscan:mm_vmscan_throttled %[1]s{ @throttle_count[comm, pid] = count(); @throttle_reason[args->reason] = count(); @throttle_delay_us[comm, pid] = sum(args->usec_delayed); }
`,
	},
}

// tracepointExists checks tracefs; when tracefs is not mounted it returns
// true for the long-standing reclaim tracepoints and lets bpftrace decide.
func tracepointExists(sysRoot, event string) bool {
	known := false
	for _, dir := range []string{"kernel/tracing/events", "kernel/debug/tracing/events"} {
		base := filepath.Join(sysRoot, dir)
		if _, err := os.Stat(base); err != nil {
			continue
		}
		known = true
		if _, err := os.Stat(filepath.Join(base, event)); err == nil {
			return true
		}
	}
	if known {
		return false
	}
	return strings.HasPrefix(event, "vmscan/mm_vmscan_direct") || strings.HasPrefix(event, "vmscan/mm_vmscan_memcg")
}

func directReclaimTool(ctx context.Context, e *Env, in Input) (string, error) {
	filter := ""
	if in.PID > 0 {
		filter = fmt.Sprintf("/pid == %d/ ", in.PID)
	}
	var script strings.Builder
	var covered, missing []string
	for _, p := range reclaimProbes {
		if !tracepointExists(e.SysRoot, p.event) {
			missing = append(missing, p.title)
			continue
		}
		covered = append(covered, p.title)
		fmt.Fprintf(&script, p.script, filter)
	}
	if len(covered) == 0 {
		return "", fmt.Errorf("this kernel has no vmscan/compaction tracepoints")
	}
	// Clear the start-time maps before exiting so they are not printed; only
	// reference maps whose probes are attached, or bpftrace rejects the script.
	clears := ""
	for _, m := range []string{"@dr_start", "@mr_start"} {
		if strings.Contains(script.String(), m+"[tid] = nsecs") {
			clears += "clear(" + m + "); "
		}
	}
	fmt.Fprintf(&script, "interval:s:%d { %sexit(); }", in.Duration, clears)
	full := script.String()

	res, err := e.Runner.Run(ctx, bpftraceCmd(in.Duration, "-e", full))
	if err != nil {
		return "", err
	}
	raw := dropScratchMaps(res.Stdout)
	res.Stdout = ""
	header := compactCmdLine(formatCmd(res))
	if _, err := checkExit(res); err != nil {
		return header + Truncate(raw, 2000, 0.5), err
	}

	var b strings.Builder
	b.WriteString(header)
	fmt.Fprintf(&b, "Traced for %ds", in.Duration)
	if in.PID > 0 {
		fmt.Fprintf(&b, " (only stalls entered by pid %d)", in.PID)
	}
	b.WriteString(".\nCovered: " + strings.Join(covered, "; ") + "\n")
	if len(missing) > 0 {
		b.WriteString("Not available on this kernel: " + strings.Join(missing, "; ") + "\n")
	}
	b.WriteString(summarizeReclaim(parseBpftraceText(raw), in.TopN))
	return b.String(), nil
}

// bpftraceMaps holds `bpftrace` text output: keyed maps and histograms.
type bpftraceMaps struct {
	vals  map[string]map[string]int64 // @name -> key -> value
	hists map[string][]string         // @name -> histogram lines
}

var mapLine = regexp.MustCompile(`^@(\w+)\[(.*)\]: (-?\d+)$`)

func parseBpftraceText(out string) bpftraceMaps {
	m := bpftraceMaps{vals: map[string]map[string]int64{}, hists: map[string][]string{}}
	var hist string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, " \r")
		if hist != "" {
			if strings.HasPrefix(line, "[") || strings.HasPrefix(line, "(") {
				m.hists[hist] = append(m.hists[hist], line)
				continue
			}
			hist = ""
		}
		if sm := mapLine.FindStringSubmatch(line); sm != nil {
			v, _ := strconv.ParseInt(sm[3], 10, 64)
			if m.vals[sm[1]] == nil {
				m.vals[sm[1]] = map[string]int64{}
			}
			m.vals[sm[1]][sm[2]] = v
			continue
		}
		if strings.HasPrefix(line, "@") && strings.HasSuffix(line, ":") {
			hist = strings.TrimSuffix(strings.TrimPrefix(line, "@"), ":")
		}
	}
	return m
}

type procStall struct {
	comm, pid                string
	count, total, max, pages int64
}

func summarizeReclaim(m bpftraceMaps, topN int) string {
	var b strings.Builder
	any := false
	section := func(prefix, title, meaning string) {
		counts := m.vals[prefix+"_count"]
		if len(counts) == 0 {
			return
		}
		any = true
		var rows []procStall
		var events, total, worst int64
		for key, c := range counts {
			comm, pid := splitCommPID(key)
			r := procStall{comm: comm, pid: pid, count: c,
				total: m.vals[prefix+"_total_us"][key], max: m.vals[prefix+"_max_us"][key], pages: m.vals[prefix+"_pages"][key]}
			rows = append(rows, r)
			events += c
			total += r.total
			worst = max(worst, r.max)
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].total > rows[j].total })
		// Short-lived workers (one pid per request or loop) spread a single
		// culprit over many rows; summarise by command too.
		type agg struct {
			comm         string
			count, total int64
			pids         int
		}
		byComm := map[string]*agg{}
		for _, r := range rows {
			a := byComm[r.comm]
			if a == nil {
				a = &agg{comm: r.comm}
				byComm[r.comm] = a
			}
			a.count += r.count
			a.total += r.total
			a.pids++
		}
		fmt.Fprintf(&b, "\n== %s ==\n%s\n", title, meaning)
		fmt.Fprintf(&b, "%d stalls in %d processes, total stalled %.1f ms, worst single stall %.1f ms\n",
			events, len(rows), float64(total)/1000, float64(worst)/1000)
		if h := m.hists[prefix+"_latency_us"]; len(h) > 0 {
			b.WriteString("Stall latency (us):\n" + strings.Join(h, "\n") + "\n")
		}
		if o := m.vals[prefix+"_order"]; len(o) > 0 {
			b.WriteString("Allocation order (0 = single page; >0 = contiguous 2^order pages): " + formatKeyCounts(o) + "\n")
		}
		if len(byComm) < len(rows) {
			aggs := make([]*agg, 0, len(byComm))
			for _, a := range byComm {
				aggs = append(aggs, a)
			}
			sort.Slice(aggs, func(i, j int) bool { return aggs[i].total > aggs[j].total })
			b.WriteString("By command:")
			for i, a := range aggs {
				if i >= topN {
					break
				}
				fmt.Fprintf(&b, " %s %d stalls, %.1f ms (%d pids);", a.comm, a.count, float64(a.total)/1000, a.pids)
			}
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "Top processes by total stall time:\n  %-16s %8s %7s %10s %9s %9s %10s\n", "COMM", "PID", "STALLS", "TOTAL_MS", "AVG_US", "MAX_US", "RECLAIMED")
		for i, r := range rows {
			if i >= topN {
				fmt.Fprintf(&b, "  ... %d more processes\n", len(rows)-topN)
				break
			}
			avg := int64(0)
			if r.count > 0 {
				avg = r.total / r.count
			}
			fmt.Fprintf(&b, "  %-16s %8s %7d %10.1f %9d %9d %10s\n", r.comm, r.pid, r.count, float64(r.total)/1000, avg, r.max, fmt.Sprintf("%d pg", r.pages))
		}
	}
	section("direct", "Direct reclaim (global)",
		"The system ran short of free memory; these tasks had to free pages themselves before their allocation could continue.")
	section("memcg", "Memcg reclaim (cgroup limit)",
		"These tasks' cgroup reached memory.high/memory.max; they reclaimed within the cgroup before continuing. Common in containers even when the host has free memory.")

	if c := m.vals["compact_count"]; len(c) > 0 {
		any = true
		b.WriteString("\n== Direct compaction ==\nTasks needed physically contiguous memory and compacted it synchronously (fragmentation).\n")
		if o := m.vals["compact_order"]; len(o) > 0 {
			b.WriteString("Requested order: " + formatKeyCounts(o) + "  (order 9 on x86/arm64-4K = 2MB THP)\n")
		}
		b.WriteString("Top processes: " + topKeyCounts(c, topN) + "\n")
	}
	if c := m.vals["throttle_count"]; len(c) > 0 {
		any = true
		b.WriteString("\n== Reclaim throttling ==\nTasks were made to sleep because reclaim could not make progress.\n")
		if r := m.vals["throttle_reason"]; len(r) > 0 {
			named := map[string]int64{}
			for k, v := range r {
				named[throttleReason(k)] += v
			}
			b.WriteString("By reason: " + formatKeyCounts(named) + "\n")
		}
		b.WriteString("Top processes (events): " + topKeyCounts(c, topN) + "\n")
	}
	if !any {
		b.WriteString("\nNo task stalled in direct reclaim, memcg reclaim or direct compaction during the window.\n" +
			"If latency spikes are intermittent, run again with a longer duration while they happen.\n")
	}
	return b.String()
}

func throttleReason(k string) string {
	switch k {
	case "0":
		return "writeback"
	case "1":
		return "isolated"
	case "2":
		return "no-progress"
	case "3":
		return "congested"
	}
	return "reason-" + k
}

// splitCommPID splits a "comm, pid" map key; comm may itself contain commas.
func splitCommPID(key string) (string, string) {
	i := strings.LastIndex(key, ", ")
	if i < 0 {
		return key, "-"
	}
	return key[:i], key[i+2:]
}

func formatKeyCounts(m map[string]int64) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, errA := strconv.Atoi(keys[i])
		c, errC := strconv.Atoi(keys[j])
		if errA == nil && errC == nil {
			return a < c
		}
		return keys[i] < keys[j]
	})
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%d", k, m[k])
	}
	return strings.Join(parts, ", ")
}

func topKeyCounts(m map[string]int64, topN int) string {
	type kv struct {
		k string
		v int64
	}
	var all []kv
	for k, v := range m {
		all = append(all, kv{k, v})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].v > all[j].v })
	var parts []string
	for i, x := range all {
		if i >= topN {
			break
		}
		comm, pid := splitCommPID(x.k)
		parts = append(parts, fmt.Sprintf("%s(%s)=%d", comm, pid, x.v))
	}
	return strings.Join(parts, ", ")
}
