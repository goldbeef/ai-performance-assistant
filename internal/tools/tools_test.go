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

type fakeRunner struct {
	calls []Command
	out   map[string]CmdResult // keyed by first candidate name
	// byArgs, when set, is checked first, keyed by "name arg1 arg2...".
	byArgs map[string]CmdResult
	err    error
}

func (f *fakeRunner) Run(_ context.Context, c Command) (CmdResult, error) {
	f.calls = append(f.calls, c)
	if f.err != nil {
		return CmdResult{}, f.err
	}
	r, ok := f.byArgs[strings.Join(append([]string{c.Names[0]}, c.Args...), " ")]
	if !ok {
		r = f.out[c.Names[0]]
	}
	r.Path = "/usr/bin/" + c.Names[0]
	r.Args = c.Args
	return r, nil
}

func testEnv(t *testing.T, r Runner) *Env {
	t.Helper()
	proc := t.TempDir()
	if err := os.MkdirAll(filepath.Join(proc, "42"), 0o755); err != nil {
		t.Fatal(err)
	}
	return &Env{
		Runner: r, ProcRoot: proc, SysRoot: t.TempDir(), OS: "linux",
		MaxOutput: 8000, MaxDuration: 30, MaxLongDuration: 120, IsRoot: func() bool { return true },
	}
}

func TestValidate(t *testing.T) {
	fr := &fakeRunner{out: map[string]CmdResult{}}
	reg := NewRegistry(testEnv(t, fr), Options{})
	cases := []struct {
		tool, in, wantErr string
	}{
		{"vmstat", `{"duration":31}`, "duration must be between"},
		{"vmstat", `{"pid":42}`, "pid is not accepted"},
		{"vmstat", `{"cmd":"rm -rf /"}`, "unknown field"},
		{"process_info", `{}`, "pid is required"},
		{"process_info", `{"pid":7}`, "does not exist"},
		{"cpu_profile", `{"top_n":500}`, "top_n must be"},
		{"nope", `{}`, "unknown tool"},
	}
	for _, c := range cases {
		r := reg.Execute(context.Background(), c.tool, json.RawMessage(c.in))
		if !r.IsError || !strings.Contains(r.Output, c.wantErr) {
			t.Errorf("%s %s: got %+v, want error containing %q", c.tool, c.in, r, c.wantErr)
		}
	}
	if len(fr.calls) != 0 {
		t.Fatalf("invalid input must not run commands, ran %v", fr.calls)
	}
}

func TestExecuteBuildsFixedArgv(t *testing.T) {
	fr := &fakeRunner{out: map[string]CmdResult{"pidstat": {Stdout: "Linux ...\n"}}}
	reg := NewRegistry(testEnv(t, fr), Options{})
	r := reg.Execute(context.Background(), "pidstat", json.RawMessage(`{"pid":42,"duration":3}`))
	if r.IsError {
		t.Fatalf("unexpected error: %s", r.Output)
	}
	got := strings.Join(fr.calls[0].Args, " ")
	if got != "-u -d -w -t -p 42 1 3" {
		t.Fatalf("argv = %q", got)
	}
	if fr.calls[0].Timeout < 3*time.Second {
		t.Fatalf("timeout %v shorter than sampling window", fr.calls[0].Timeout)
	}
	if !strings.HasPrefix(r.Output, "$ pidstat -u -d -w -t -p 42 1 3  (exit=0") {
		t.Fatalf("output header: %q", r.Output)
	}
}

func TestGates(t *testing.T) {
	fr := &fakeRunner{}
	env := testEnv(t, fr)
	env.IsRoot = func() bool { return false }
	reg := NewRegistry(env, Options{})
	if r := reg.Execute(context.Background(), "runqlat", nil); !r.IsError || !strings.Contains(r.Output, "needs root") {
		t.Fatalf("root gate: %+v", r)
	}
	env.OS = "darwin"
	if r := reg.Execute(context.Background(), "vmstat", nil); !r.IsError || !strings.Contains(r.Output, "only runs on Linux") {
		t.Fatalf("os gate: %+v", r)
	}
	noBPF := NewRegistry(testEnv(t, fr), Options{DisableBPF: true})
	if _, ok := noBPF.Lookup("cpu_profile"); ok {
		t.Fatal("DisableBPF should drop eBPF tools")
	}
	if _, ok := noBPF.Lookup("vmstat"); !ok {
		t.Fatal("DisableBPF should keep classic tools")
	}
}

func TestNotFoundHint(t *testing.T) {
	fr := &fakeRunner{err: ErrNotFound}
	reg := NewRegistry(testEnv(t, fr), Options{})
	r := reg.Execute(context.Background(), "biolatency", nil)
	if !r.IsError || !strings.Contains(r.Output, "bpfcc-tools") {
		t.Fatalf("got %+v", r)
	}
}

func TestNonZeroExitIsError(t *testing.T) {
	fr := &fakeRunner{out: map[string]CmdResult{"iostat": {Stdout: "partial\n", Stderr: "boom", ExitCode: 2}}}
	reg := NewRegistry(testEnv(t, fr), Options{})
	r := reg.Execute(context.Background(), "iostat", nil)
	if !r.IsError || !strings.Contains(r.Output, "partial") || !strings.Contains(r.Output, "exited with code 2") {
		t.Fatalf("got %+v", r)
	}
}

func TestOutputTruncated(t *testing.T) {
	big := strings.Repeat("0123456789abcdef\n", 2000)
	fr := &fakeRunner{out: map[string]CmdResult{"mpstat": {Stdout: big}}}
	env := testEnv(t, fr)
	env.MaxOutput = 1000
	reg := NewRegistry(env, Options{})
	r := reg.Execute(context.Background(), "mpstat", nil)
	if len(r.Output) > 1100 || !strings.Contains(r.Output, "truncated") {
		t.Fatalf("len=%d output=%q", len(r.Output), r.Output[:200])
	}
}

func TestTruncate(t *testing.T) {
	s := "line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\n"
	got := Truncate(s, 24, 0.5)
	if !strings.HasPrefix(got, "line1\n") || !strings.HasSuffix(got, "line8\n") || !strings.Contains(got, "truncated") {
		t.Fatalf("got %q", got)
	}
	if Truncate("short", 100, 0.5) != "short" {
		t.Fatal("short strings must be unchanged")
	}
}

func TestSummarizeFolded(t *testing.T) {
	in := "java;start;run;hot 70\njava;start;run;cold 10\nnginx;main;epoll_wait 20\nbad line\n"
	got := SummarizeFolded(in, 5, "samples")
	for _, want := range []string{
		"Total: 100 samples across 3 unique stacks",
		" 80.0%          80  java",
		" 70.0%          70  hot",
		"hot <- run <- start <- java",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if !strings.Contains(SummarizeFolded("", 5, "us"), "No stacks") {
		t.Error("empty input")
	}
}

func TestProcessInfoCgroupV2(t *testing.T) {
	env := testEnv(t, &fakeRunner{})
	pdir := filepath.Join(env.ProcRoot, "42")
	write := func(p, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(pdir, "comm"), "api\n")
	write(filepath.Join(pdir, "status"), "Name:\tapi\nThreads:\t64\n")
	write(filepath.Join(pdir, "limits"), "Limit Soft Hard\nMax open files 1024 4096 files\nMax cpu time unlimited\n")
	write(filepath.Join(pdir, "cgroup"), "0::/kubepods/pod1/c1\n")
	cg := filepath.Join(env.SysRoot, "fs", "cgroup", "kubepods", "pod1", "c1")
	write(filepath.Join(cg, "cpu.stat"), "nr_periods 100\nnr_throttled 60\nthrottled_usec 900000\n")
	write(filepath.Join(cg, "cpu.max"), "50000 100000\n")

	reg := NewRegistry(env, Options{})
	r := reg.Execute(context.Background(), "process_info", json.RawMessage(`{"pid":42}`))
	if r.IsError {
		t.Fatal(r.Output)
	}
	for _, want := range []string{"comm=api", "Threads:\t64", "Max open files", "nr_throttled 60", "[cpu.max]\n50000 100000"} {
		if !strings.Contains(r.Output, want) {
			t.Errorf("missing %q in:\n%s", want, r.Output)
		}
	}
	if strings.Contains(r.Output, "Max cpu time") {
		t.Error("limits should be filtered")
	}
}

func TestExecRunner(t *testing.T) {
	ctx := context.Background()
	res, err := ExecRunner{}.Run(ctx, Command{Names: []string{"/nonexistent/x", "echo"}, Args: []string{"hi"}})
	if err != nil || res.Stdout != "hi\n" || res.ExitCode != 0 {
		t.Fatalf("echo: %+v %v", res, err)
	}
	if _, err := (ExecRunner{}).Run(ctx, Command{Names: []string{"definitely-not-a-binary-xyz"}}); err == nil {
		t.Fatal("want ErrNotFound")
	}
	res, err = ExecRunner{}.Run(ctx, Command{Names: []string{"sleep"}, Args: []string{"10"}, StopAfter: 100 * time.Millisecond, Timeout: 5 * time.Second})
	if err != nil || !res.Interrupted || res.Elapsed > 3*time.Second {
		t.Fatalf("StopAfter: %+v %v", res, err)
	}
	res, err = ExecRunner{}.Run(ctx, Command{Names: []string{"sleep"}, Args: []string{"10"}, Timeout: 200 * time.Millisecond})
	if err != nil || !res.TimedOut {
		t.Fatalf("Timeout: %+v %v", res, err)
	}
}

func TestKernelLogSince(t *testing.T) {
	dmesg := `[Sat Dec  5 08:39:15 2026] nf_conntrack: table full, dropping packet
[Sat Dec  5 08:39:15 2026] continuation of an old message
    indented continuation
[Sat Dec  5 08:44:01 2026] netem: version 1.3
[Sat Dec  5 08:45:30 2026] new message
`
	fr := &fakeRunner{out: map[string]CmdResult{"dmesg": {Stdout: dmesg}}}
	env := testEnv(t, fr)
	env.LogSince = time.Date(2026, 12, 5, 8, 44, 1, 500, time.Local)
	r := NewRegistry(env, Options{}).Execute(context.Background(), "kernel_log", json.RawMessage(`{}`))
	if r.IsError {
		t.Fatal(r.Output)
	}
	if strings.Contains(r.Output, "table full") || strings.Contains(r.Output, "indented") {
		t.Errorf("old lines leaked:\n%s", r.Output)
	}
	for _, want := range []string{"[note] 3 kernel messages from before 08:44:01 are omitted.", "netem: version 1.3", "new message"} {
		if !strings.Contains(r.Output, want) {
			t.Errorf("missing %q:\n%s", want, r.Output)
		}
	}

	env.LogSince = time.Time{}
	r = NewRegistry(env, Options{}).Execute(context.Background(), "kernel_log", json.RawMessage(`{}`))
	if !strings.Contains(r.Output, "table full") || strings.Contains(r.Output, "[note]") {
		t.Errorf("without LogSince everything is shown:\n%s", r.Output)
	}
}
