package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const healthyMeminfo = `MemTotal:        4000000 kB
MemFree:          500000 kB
MemAvailable:    3000000 kB
Cached:          2400000 kB
Active(anon):     300000 kB
Inactive(anon):   100000 kB
Active(file):    1200000 kB
Inactive(file):  1100000 kB
Unevictable:           0 kB
Mlocked:               0 kB
SwapCached:            0 kB
SwapTotal:             0 kB
SwapFree:              0 kB
Dirty:              2048 kB
Writeback:             0 kB
Mapped:           200000 kB
Shmem:             20000 kB
`

func vmstat(refault, scanK, scanD, stealK, stealD, majflt int64) map[string]int64 {
	return map[string]int64{
		"workingset_refault_file": refault, "workingset_activate_file": refault / 2,
		"pgscan_kswapd": scanK, "pgscan_direct": scanD, "pgsteal_kswapd": stealK, "pgsteal_direct": stealD,
		"pgactivate": 1000, "pgdeactivate": 500, "pgmajfault": majflt,
	}
}

var defaultDirty = dirtyLimits{Ratio: 20, BackgroundRatio: 10, ok: true}

func TestPageCacheHealthy(t *testing.T) {
	mem := parseKV(healthyMeminfo)
	out := pageCacheAnalysis(mem, vmstat(0, 0, 0, 0, 0, 10), vmstat(0, 0, 0, 0, 0, 10), 5, defaultDirty, 4096)
	for _, want := range []string{
		"Active(file)                      1171   30.0%",
		"Inactive(file)                    1074   27.5%",
		"inactive:active = 0.92",
		"Shmem (tmpfs/shm/memfd)             19    0.5%",
		"[ok] no reclaim, refault or dirty-page pressure",
		"background 273 MB, throttle 546 MB",
	} {
		if !strings.Contains(squash(out), squash(want)) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "[warn]") {
		t.Errorf("healthy box must not warn:\n%s", out)
	}
}

func TestPageCacheThrashing(t *testing.T) {
	mem := parseKV(healthyMeminfo)
	mem["MemAvailable"], mem["MemFree"] = 150000, 40000
	mem["Active(file)"], mem["Inactive(file)"] = 120000, 20000
	before := vmstat(1000, 10000, 2000, 9000, 1000, 100)
	after := vmstat(6000, 60000, 12000, 39000, 3000, 2100) // over 5s
	out := pageCacheAnalysis(mem, before, after, 5, defaultDirty, 4096)
	for _, want := range []string{
		"workingset_refault_file           1000.0  (3.91 MB/s)",
		"pgscan_direct                     2000.0",
		"reclaim efficiency                  53%",
		"pgmajfault                         400.0  major",
		"[warn] page-cache thrashing: 1000 file pages/s",
		"[warn] direct reclaim is running (2000 pages/s scanned)",
		"[warn] inactive file list is small (inactive:active = 0.17)",
		"[warn] file cache squeezed to 3.5% of RAM with MemAvailable at 3.8%",
	} {
		if !strings.Contains(squash(out), squash(want)) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "kswapd is reclaiming in the background") {
		t.Error("kswapd-only note must not appear when direct reclaim is active")
	}
}

func TestPageCacheDirtyAndShmem(t *testing.T) {
	mem := parseKV(healthyMeminfo)
	mem["Dirty"], mem["Writeback"] = 450000, 50000 // throttle ≈ 20% of (500000+2300000) = 560000 kB
	mem["Shmem"] = 900000
	out := pageCacheAnalysis(mem, nil, nil, 5, defaultDirty, 4096)
	for _, want := range []string{
		"[warn] dirty+writeback (488 MB) is near the throttle threshold (546 MB)",
		"[info] Shmem is 37.5% of Cached (878 MB)",
		"reclaim rates not measured",
	} {
		if !strings.Contains(squash(out), squash(want)) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// dirty_bytes overrides the ratio.
	d := dirtyLimits{Ratio: 20, BackgroundRatio: 10, Bytes: 1 << 30, BackgroundBytes: 256 << 20, ok: true}
	if bg, hard := d.thresholdsKB(2800000); bg != 262144 || hard != 1048576 {
		t.Fatalf("bytes thresholds: %d %d", bg, hard)
	}
}

func TestPageCacheTinyDirtyLimit(t *testing.T) {
	mem := parseKV(healthyMeminfo)
	tiny := dirtyLimits{Bytes: 8 << 20, BackgroundBytes: 4 << 20, ok: true} // ratios read 0 once *_bytes is set
	mem["Dirty"], mem["Writeback"] = 3600, 4052
	out := pageCacheAnalysis(mem, nil, nil, 5, tiny, 4096)
	want := "[warn] the dirty throttle threshold is only 8 MB (0.2% of RAM; the default vm.dirty_ratio=20 would allow about 546 MB)"
	if !strings.Contains(squash(out), squash(want)) {
		t.Errorf("missing %q in:\n%s", want, out)
	}
	// A snapshot between bursts still warns: the limit itself is the problem.
	mem["Dirty"], mem["Writeback"] = 0, 0
	if out := pageCacheAnalysis(mem, nil, nil, 5, tiny, 4096); !strings.Contains(out, "[warn] the dirty throttle threshold is only 8 MB") {
		t.Errorf("tiny limit between bursts should still warn:\n%s", out)
	}
	// The default 20% must not trigger it (TestPageCacheHealthy checks no warn).
	if out := pageCacheAnalysis(mem, nil, nil, 5, defaultDirty, 4096); strings.Contains(out, "threshold is only") {
		t.Errorf("default limits flagged:\n%s", out)
	}
}

func TestPageCacheOldKernelCounters(t *testing.T) {
	// Kernels before 5.9 only have workingset_refault (no _file suffix).
	before := map[string]int64{"workingset_refault": 0}
	after := map[string]int64{"workingset_refault": 50}
	out := pageCacheAnalysis(parseKV(healthyMeminfo), before, after, 5, defaultDirty, 4096)
	if !strings.Contains(squash(out), "workingset_refault_file 10.0") || !strings.Contains(squash(out), "pgscan_kswapd - (counter not available") {
		t.Fatalf("fallback counters:\n%s", out)
	}
}

func TestFreeMemoryTool(t *testing.T) {
	fr := &fakeRunner{out: map[string]CmdResult{"free": {Stdout: "              total        used\nMem:           3906         600\n"}}}
	env := testEnv(t, fr)
	write := func(name, data string) {
		p := filepath.Join(env.ProcRoot, name)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("meminfo", healthyMeminfo)
	write("vmstat", "workingset_refault_file 100\npgscan_kswapd 0\npgscan_direct 0\npgmajfault 7\n")
	write("sys/vm/dirty_ratio", "20\n")
	write("sys/vm/dirty_background_ratio", "10\n")

	var waited time.Duration
	old := waitFn
	waitFn = func(_ context.Context, d time.Duration) error {
		waited = d
		write("vmstat", "workingset_refault_file 130\npgscan_kswapd 0\npgscan_direct 0\npgmajfault 9\n")
		return nil
	}
	t.Cleanup(func() { waitFn = old })

	r := NewRegistry(env, Options{}).Execute(context.Background(), "free_memory", json.RawMessage(`{"duration":3}`))
	if r.IsError {
		t.Fatal(r.Output)
	}
	if waited != 3*time.Second {
		t.Fatalf("waited %v", waited)
	}
	for _, want := range []string{"Mem:           3906", "# Page cache analysis", "[info] some refaults", "# /proc/meminfo\nMemTotal:"} {
		if !strings.Contains(r.Output, want) {
			t.Errorf("missing %q in:\n%s", want, r.Output)
		}
	}
}

func squash(s string) string { return strings.Join(strings.Fields(s), " ") }

func TestRefaultCgroupHint(t *testing.T) {
	// Host has plenty of memory, yet refaults are high: a limited cgroup is thrashing.
	before := vmstat(0, 0, 0, 0, 0, 0)
	after := vmstat(1_000_000, 0, 0, 0, 0, 0)
	out := pageCacheAnalysis(parseKV(healthyMeminfo), before, after, 5, defaultDirty, 4096)
	if !strings.Contains(out, "probably inside a memory-limited cgroup") {
		t.Fatalf("cgroup hint missing:\n%s", out)
	}
	// Host itself short of memory: no cgroup hint.
	mem := parseKV(healthyMeminfo)
	mem["MemAvailable"] = 200000
	if out := pageCacheAnalysis(mem, before, after, 5, defaultDirty, 4096); strings.Contains(out, "memory-limited cgroup") {
		t.Fatalf("unexpected cgroup hint:\n%s", out)
	}
}
