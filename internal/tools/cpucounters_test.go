package tools

import (
	"context"
	"strings"
	"testing"
)

func TestCPUCountersNoPMU(t *testing.T) {
	// perf 6.8 in a VirtualBox VM.
	fr := &fakeRunner{out: map[string]CmdResult{"perf": {Stderr: `<not supported>,,cycles,0,100.00,,
<not supported>,,instructions,0,100.00,,
<not supported>,,cache-references,0,100.00,,
<not supported>,,cache-misses,0,100.00,,
4005.86,msec,task-clock,4005857775,100.00,4.000,CPUs utilized
`}}}
	out, err := cpuCountersTool().Run(context.Background(), testEnv(t, fr), Input{PID: 42, Duration: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"[warn] hardware performance counters are unavailable", "lower confidence", "cycles            not supported", "4006 ms on CPU"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if args := strings.Join(fr.calls[0].Args, " "); !strings.Contains(args, "-p 42 -- sleep 1") {
		t.Errorf("args = %s", args)
	}
}

func TestCPUCountersMemoryBound(t *testing.T) {
	m := parsePerfStat(`5000000000,,cycles,1000,100.00,,
2000000000,,instructions,1000,100.00,0.40,insn per cycle
60000000,,cache-references,1000,80.00,,
30000000,,cache-misses,1000,80.00,50.00,of all cache refs
1000.00,msec,task-clock,1000,100.00,1.000,CPUs utilized
`)
	out := cpuCountersReport(m, "PID 42", 1)
	for _, want := range []string{"[warn] IPC 0.40 with 15.0 cache misses per 1000 instructions", "memory-bandwidth", "multiplexed", "50.0% of cache references missed"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestCPUCountersHealthyAndIdle(t *testing.T) {
	out := cpuCountersReport(parsePerfStat("4000,,cycles,1,100.00,,\n10000,,instructions,1,100.00,,\n100,,cache-references,1,100.00,,\n1,,cache-misses,1,100.00,,\n"), "whole host", 1)
	if !strings.Contains(out, "[ok] IPC 2.50") {
		t.Errorf("healthy:\n%s", out)
	}
	out = cpuCountersReport(parsePerfStat("<not counted>,,cycles,0,100.00,,\n<not counted>,,instructions,0,100.00,,\n"), "PID 42", 1)
	if !strings.Contains(out, "did not run on a CPU") {
		t.Errorf("idle:\n%s", out)
	}
}
