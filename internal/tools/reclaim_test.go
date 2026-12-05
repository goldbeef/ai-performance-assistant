package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const reclaimOut = `Attaching 7 probes...


@compact_count[java, 4242]: 3

@compact_order[9]: 3

@direct_count[stress-ng-vm, 1201]: 4
@direct_count[java, 4242]: 12
@direct_count[java, 4243]: 2

@direct_latency_us: 
[256, 512)             3 |@@@@@@@@@                    |
[512, 1K)              9 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|
[1K, 2K)               4 |@@@@@@@@@@@@@                |

@direct_max_us[stress-ng-vm, 1201]: 1800
@direct_max_us[java, 4242]: 1500

@direct_order[0]: 14
@direct_order[3]: 2

@direct_pages[java, 4242]: 380
@direct_pages[stress-ng-vm, 1201]: 120

@direct_total_us[stress-ng-vm, 1201]: 4000
@direct_total_us[java, 4242]: 9000
@direct_total_us[java, 4243]: 1000

@dr_start[999]: 123456
@throttle_count[kswapd0, 80]: 2
@throttle_delay_us[kswapd0, 80]: 20000
@throttle_reason[2]: 2
`

// fakeTracefs creates events/<name> dirs for the given tracepoints.
func fakeTracefs(t *testing.T, env *Env, events ...string) {
	t.Helper()
	for _, ev := range events {
		if err := os.MkdirAll(filepath.Join(env.SysRoot, "kernel/tracing/events", ev), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDirectReclaimTool(t *testing.T) {
	fr := &fakeRunner{out: map[string]CmdResult{"bpftrace": {Stdout: reclaimOut}}}
	env := testEnv(t, fr)
	fakeTracefs(t, env, "vmscan/mm_vmscan_direct_reclaim_begin", "vmscan/mm_vmscan_memcg_reclaim_begin",
		"compaction/mm_compaction_try_to_compact_pages", "vmscan/mm_vmscan_throttled")
	r := NewRegistry(env, Options{}).Execute(context.Background(), "direct_reclaim", json.RawMessage(`{"duration":5,"top_n":1}`))
	if r.IsError {
		t.Fatal(r.Output)
	}
	script := fr.calls[0].Args[1]
	for _, want := range []string{"mm_vmscan_direct_reclaim_begin {", "mm_vmscan_memcg_reclaim_end", "mm_compaction_try_to_compact_pages",
		"mm_vmscan_throttled", "interval:s:5 { clear(@dr_start); clear(@mr_start); exit(); }"} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q:\n%s", want, script)
		}
	}
	out := squash(r.Output)
	for _, want := range []string{
		"== Direct reclaim (global) ==",
		"18 stalls in 3 processes, total stalled 14.0 ms, worst single stall 1.8 ms",
		"By command: java 14 stalls, 10.0 ms (2 pids);",
		"[512, 1K) 9",
		"Allocation order (0 = single page; >0 = contiguous 2^order pages): 0=14, 3=2",
		"java 4242 12 9.0 750 1500 380 pg", // top_n=1: java (9ms) beats stress-ng (4ms)
		"... 2 more processes",
		"== Direct compaction ==", "Requested order: 9=3", "java(4242)=3",
		"By reason: no-progress=2", "kswapd0(80)=2",
	} {
		if !strings.Contains(out, squash(want)) {
			t.Errorf("missing %q in:\n%s", want, r.Output)
		}
	}
	if strings.Contains(r.Output, "@dr_start[999]") || strings.Contains(r.Output, "Memcg reclaim (cgroup limit) ==") {
		t.Errorf("scratch map leaked or empty memcg section shown:\n%s", r.Output)
	}
}

func TestDirectReclaimScriptAdaptsToKernel(t *testing.T) {
	fr := &fakeRunner{out: map[string]CmdResult{"bpftrace": {Stdout: "Attaching 3 probes...\n"}}}
	env := testEnv(t, fr)
	// Older kernel: no throttled tracepoint, no memcg tracepoints.
	fakeTracefs(t, env, "vmscan/mm_vmscan_direct_reclaim_begin", "compaction/mm_compaction_try_to_compact_pages")
	r := NewRegistry(env, Options{}).Execute(context.Background(), "direct_reclaim", json.RawMessage(`{"pid":42,"duration":3}`))
	if r.IsError {
		t.Fatal(r.Output)
	}
	script := fr.calls[0].Args[1]
	if strings.Contains(script, "throttled") || strings.Contains(script, "memcg") || strings.Contains(script, "@mr_start") {
		t.Errorf("must not attach missing tracepoints:\n%s", script)
	}
	if !strings.Contains(script, "mm_vmscan_direct_reclaim_begin /pid == 42/ {") || !strings.Contains(script, "{ clear(@dr_start); exit(); }") {
		t.Errorf("pid filter / clears wrong:\n%s", script)
	}
	for _, want := range []string{"Not available on this kernel: memcg reclaim", "only stalls entered by pid 42", "No task stalled in direct reclaim"} {
		if !strings.Contains(r.Output, want) {
			t.Errorf("missing %q in:\n%s", want, r.Output)
		}
	}
}

func TestTracepointExistsWithoutTracefs(t *testing.T) {
	dir := t.TempDir()
	if !tracepointExists(dir, "vmscan/mm_vmscan_direct_reclaim_begin") || tracepointExists(dir, "vmscan/mm_vmscan_throttled") {
		t.Fatal("without tracefs, assume only the long-standing reclaim tracepoints")
	}
}

const vmZoneinfo = `Node 0, zone      DMA
  per-node stats
      nr_inactive_anon 12
  pages free     545886
        boost    0
        min      9780
        low      12225
        high     14670
        spanned  1048576
        present  1048576
        managed  854811
Node 0, zone    DMA32
  pages free     0
        min      0
        low      0
        high     0
        managed  0
Node 0, zone   Normal
  pages free     1597
        min      1483
        low      1853
        high     2223
        managed  122995
`

func TestDirectReclaimAnalysisZoneFallback(t *testing.T) {
	zones := parseZoneinfo(vmZoneinfo)
	if len(zones) != 2 || zones[1].Name != "Normal" || zones[1].Free != 1597 || zones[1].Low != 1853 {
		t.Fatalf("zones: %+v", zones)
	}
	quiet := map[string]int64{"allocstall_normal": 0, "allocstall_movable": 0, "pgscan_direct": 0, "pgsteal_direct": 0, "compact_stall": 0}
	psi := "some avg10=0.00 avg60=0.00 avg300=0.00 total=1209\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1166\n"
	out := directReclaimAnalysis(parseKV(healthyMeminfo), quiet, quiet, 5, zones, psi, 4096)
	for _, want := range []string{
		"node 0 Normal free 6 min 6 low 7 high 9 managed 480 below low",
		"[info] node 0 Normal below the low watermark, but the node as a whole has free memory",
		"Memory PSI avg10: some 0.00%, full 0.00%",
	} {
		if !strings.Contains(squash(out), squash(want)) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "[warn]") {
		t.Errorf("a single low zone with a healthy node must not warn:\n%s", out)
	}
}

func TestDirectReclaimAnalysisStalls(t *testing.T) {
	mem := parseKV(healthyMeminfo) // SwapTotal 0
	before := map[string]int64{"allocstall_normal": 100, "allocstall_movable": 10, "pgscan_direct": 1000, "pgsteal_direct": 500,
		"pgscan_direct_throttle": 0, "compact_stall": 5, "compact_fail": 3, "compact_success": 2}
	after := map[string]int64{"allocstall_normal": 140, "allocstall_movable": 20, "pgscan_direct": 51000, "pgsteal_direct": 2500,
		"pgscan_direct_throttle": 10, "compact_stall": 25, "compact_fail": 18, "compact_success": 7}
	zones := []zone{{Node: "0", Name: "Normal", Free: 900, Min: 1000, Low: 1250, High: 1500, Managed: 500000}}
	psi := "some avg10=12.50 avg60=3.00 avg300=1.00 total=1\nfull avg10=4.20 avg60=1.00 avg300=0.50 total=1\n"
	out := directReclaimAnalysis(mem, before, after, 5, zones, psi, 4096)
	for _, want := range []string{
		"allocstall (all zones) 10.0 times a task entered direct reclaim",
		"pgscan_direct 10000.0 (39.06 MB/s)",
		"direct reclaim efficiency 4%",
		"Since boot: allocstall 160, pgscan_direct 51000",
		"BELOW MIN",
		"[warn] direct reclaim during the window: 10.0 stalls/s, 10000 pages/s scanned",
		"[warn] direct reclaim is inefficient (4% of scanned pages freed): stalls are long; there is no swap",
		"[warn] reclaim throttling (2.0/s)",
		"[warn] direct compaction is mostly failing (4.0 stalls/s, 3.0 fail vs 1.0 success)",
		"[warn] memory PSI full avg10 = 4.20%",
		"[warn] node 0 total free memory is below the min watermark",
	} {
		if !strings.Contains(squash(out), squash(want)) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestDirectReclaimAnalysisIntermittent(t *testing.T) {
	quiet := map[string]int64{"allocstall_normal": 37, "pgscan_direct": 9000, "pgsteal_direct": 4000, "compact_stall": 0}
	out := directReclaimAnalysis(parseKV(healthyMeminfo), quiet, quiet, 5, nil, "", 4096)
	if !strings.Contains(out, "[info] no direct reclaim in the window, but 37 allocation stalls since boot") {
		t.Fatalf("intermittent hint missing:\n%s", out)
	}
}
