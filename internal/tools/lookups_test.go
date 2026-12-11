package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFailedLookupsScript(t *testing.T) {
	s := failedLookupsScript([]string{"openat", "newfstatat"}, 0, 5)
	for _, want := range []string{
		"tracepoint:syscalls:sys_enter_openat,tracepoint:syscalls:sys_enter_newfstatat { @fn[tid] = args->filename; }",
		"tracepoint:syscalls:sys_exit_openat,tracepoint:syscalls:sys_exit_newfstatat /@fn[tid]/",
		"args->ret == -2", "interval:s:5 { exit(); }",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if s := failedLookupsScript([]string{"openat"}, 42, 3); !strings.Contains(s, "sys_enter_openat /pid == 42/ {") {
		t.Errorf("pid filter missing:\n%s", s)
	}
}

func TestLookupTracepoints(t *testing.T) {
	env := testEnv(t, &fakeRunner{out: map[string]CmdResult{}})
	if got := lookupTracepoints(env.SysRoot); strings.Join(got, ",") != strings.Join(lookupFallback, ",") {
		t.Errorf("no tracefs: got %v", got)
	}
	base := "kernel/tracing/events/syscalls/"
	writeFile(t, env.SysRoot, base+"sys_enter_openat/format", "\tfield:const char * filename;\toffset:24;\n")
	writeFile(t, env.SysRoot, base+"sys_enter_newfstatat/format", "\tfield:const char * filename;\toffset:24;\n")
	writeFile(t, env.SysRoot, base+"sys_enter_execve/format", "\tfield:const char * filename;\toffset:16;\n")
	writeFile(t, env.SysRoot, base+"sys_enter_readlinkat/format", "\tfield:const char * pathname;\n")
	if got := strings.Join(lookupTracepoints(env.SysRoot), ","); got != "openat,newfstatat,execve" {
		t.Errorf("got %s", got)
	}
}

const failedLookupsOut = `Attaching 18 probes...


@fn[4101]: 281473684
@enoent[bash, 4101]: 412000
@enoent[python3, 77]: 12
@enoent[sleep, 900]: 2
@enoent[sleep, 901]: 2
@enoent[sleep, 902]: 2
@enoent[bash, 4102]: 398000

@ex[bash, 4101]: /var/tmp/linux-perf-lab/data/dentry-bloat/missing-1-512345
@ex[python3, 77]: lib/missing.so
@ex[bash, 4102]: /var/tmp/linux-perf-lab/data/dentry-bloat/missing-2-498000
`

func TestFailedLookupsTool(t *testing.T) {
	fr := &fakeRunner{out: map[string]CmdResult{"bpftrace": {Stdout: failedLookupsOut}}}
	env := testEnv(t, fr)
	_ = os.MkdirAll(filepath.Join(env.ProcRoot, "77"), 0o755)
	if err := os.Symlink("/opt/app", filepath.Join(env.ProcRoot, "77", "cwd")); err != nil {
		t.Fatal(err)
	}
	out, err := failedLookupsTool().Run(context.Background(), env, Input{Duration: 5})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"82400.0  bash(4101)",
		"missing-1-512345 (/var/tmp/linux-perf-lab/data/dentry-bloat)",
		"[warn] bash(4101) fails 82400 lookups/s, e.g. in /var/tmp/linux-perf-lab/data/dentry-bloat",
		"python3(77)              /opt/app/lib/missing.so (/opt/app/lib)",
		"1.2  sleep: 3 processes, each under 1/s",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Index(out, "bash(4101)") > strings.Index(out, "bash(4102)") {
		t.Errorf("not sorted by count:\n%s", out)
	}
	if strings.Contains(out, "[warn] python3") {
		t.Errorf("2.4/s flagged:\n%s", out)
	}
}
