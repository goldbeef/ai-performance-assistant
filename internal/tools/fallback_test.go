package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// Shapes captured from Ubuntu 22.04 (bcc 0.18, bpftrace 0.14) on kernel 6.8.
const bccCompileFail = `/virtual/main.c:54:15: error: no member named 'state' in 'struct task_struct'; did you mean 'stats'?
    if (prev->state == TASK_RUNNING) {
Traceback (most recent call last):
Exception: Failed to compile BPF module <text>`

const bpftraceOffcpuJSON = `{"type": "attached_probes", "data": {"probes": 3}}
{"type": "map", "data": {"@us": {"\n    finish_task_switch.isra.0+0\n    schedule+64\n    schedule_hrtimeout_range_clock+276\n    ep_poll+900\n,\n    epoll_pwait+156\n    0xbe4a83d0fe70\n,nginx": 9000, "\n    finish_task_switch.isra.0+0\n    schedule+64\n    worker_thread+212\n    kthread+256\n,,kworker/3:1": 1000}}}
`

func TestFallbackUsedWhenBccFails(t *testing.T) {
	fr := &fakeRunner{out: map[string]CmdResult{
		"runqlat-bpfcc": {Stderr: bccCompileFail, ExitCode: 1},
		"bpftrace":      {Stdout: "Attaching 5 probes...\n@qtime[4495]: 9430781084191\n@usecs:\n[2K, 4K)  1380 |@@@@|\n"},
	}}
	reg := NewRegistry(testEnv(t, fr), Options{})
	r := reg.Execute(context.Background(), "runqlat", json.RawMessage(`{"duration":2,"pid":42}`))
	if r.IsError {
		t.Fatalf("unexpected error: %s", r.Output)
	}
	for _, want := range []string{
		"[note] bcc failed (/virtual/main.c:54:15: error: no member named 'state'",
		"cannot filter by pid",
		"[2K, 4K)  1380",
		"interval:s:2 { clear(@qtime); exit(); }",
	} {
		if !strings.Contains(r.Output, want) {
			t.Errorf("missing %q in:\n%s", want, r.Output)
		}
	}
	if strings.Contains(r.Output, "@qtime[4495]") {
		t.Error("scratch map leftovers must be dropped")
	}
	if strings.Contains(r.Output, "END") {
		t.Error("bpftrace scripts must not use END probes (broken in bpftrace 0.14 on Ubuntu 22.04)")
	}
	if len(fr.calls) != 2 || fr.calls[1].Names[0] != "bpftrace" {
		t.Fatalf("calls: %+v", fr.calls)
	}
}

func TestFallbackNotUsedWhenBccWorks(t *testing.T) {
	fr := &fakeRunner{out: map[string]CmdResult{"biolatency-bpfcc": {Stdout: "disk = sda\n"}}}
	reg := NewRegistry(testEnv(t, fr), Options{})
	r := reg.Execute(context.Background(), "biolatency", nil)
	if r.IsError || strings.Contains(r.Output, "[note]") || len(fr.calls) != 1 {
		t.Fatalf("got %+v, calls %d", r, len(fr.calls))
	}
}

func TestBothBackendsMissing(t *testing.T) {
	reg := NewRegistry(testEnv(t, &fakeRunner{err: ErrNotFound}), Options{})
	r := reg.Execute(context.Background(), "offcpu_profile", nil)
	if !r.IsError || !strings.Contains(r.Output, "bpfcc-tools") {
		t.Fatalf("got %+v", r)
	}
}

func TestOffcpuBpftraceSummary(t *testing.T) {
	fr := &fakeRunner{out: map[string]CmdResult{
		"offcputime-bpfcc": {Stderr: "cannot attach kprobe, Invalid argument\nException: Failed to attach BPF program b'oncpu' to kprobe b'finish_task_switch'", ExitCode: 1},
		"bpftrace":         {Stdout: bpftraceOffcpuJSON, Stderr: "ERROR: failed to look up stack id -17 (pid -1): -1"},
	}}
	reg := NewRegistry(testEnv(t, fr), Options{})
	r := reg.Execute(context.Background(), "offcpu_profile", json.RawMessage(`{"pid":42,"duration":3,"top_n":5}`))
	if r.IsError {
		t.Fatal(r.Output)
	}
	for _, want := range []string{
		"bcc failed (cannot attach kprobe, Invalid argument)",
		"Total: 10000 us",
		" 90.0%        9000  nginx",
		// Scheduler frames trimmed: the leaf is the real blocking point.
		" 90.0%        9000  schedule_hrtimeout_range_clock",
		"schedule_hrtimeout_range_clock <- ep_poll <- epoll_pwait <- 0xbe4a83d0fe70 <- nginx",
		"/pid == 42/",
	} {
		if !strings.Contains(r.Output, want) {
			t.Errorf("missing %q in:\n%s", want, r.Output)
		}
	}
	if strings.Contains(r.Output, "failed to look up stack id") || strings.Contains(r.Output, "finish_task_switch.isra") {
		t.Errorf("noise not removed:\n%s", r.Output)
	}
}

func TestSplitStackKey(t *testing.T) {
	comm, k, u := splitStackKey("\n    a+4\n    b\n,\n    u1+8\n,my;proc")
	if comm != "my_proc" || strings.Join(k, ",") != "a,b" || strings.Join(u, ",") != "u1" {
		t.Fatalf("comm=%q k=%v u=%v", comm, k, u)
	}
	comm, k, u = splitStackKey("\n    a\n,,kworker/0:1")
	if comm != "kworker/0:1" || len(k) != 1 || len(u) != 0 {
		t.Fatalf("comm=%q k=%v u=%v", comm, k, u)
	}
}
