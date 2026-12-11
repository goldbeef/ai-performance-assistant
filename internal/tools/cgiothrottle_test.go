package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseIOMax(t *testing.T) {
	got := parseIOMax("8:0 rbps=max wbps=1048576 riops=max wiops=max\n8:16 rbps=max wbps=max riops=max wiops=max\n")
	if len(got) != 1 || got[0].dev != "8:0" || got[0].wbps != 1048576 || got[0].rbps != -1 || got[0].wiops != -1 {
		t.Fatalf("parseIOMax: %+v", got)
	}
	st := parseIOStat("8:0 rbytes=10 wbytes=2048 rios=1 wios=3 dbytes=0 dios=0\n")
	if c := st["8:0"]; c.wbytes != 2048 || c.wios != 3 || c.rbytes != 10 {
		t.Fatalf("parseIOStat: %+v", st)
	}
}

func TestIOThrottledCgroups(t *testing.T) {
	env := testEnv(t, &fakeRunner{out: map[string]CmdResult{}})
	ws := func(name, data string) { writeFile(t, env.SysRoot, "fs/cgroup/"+name, data) }
	ws("cgroup.controllers", "cpu memory io\n")
	ws("lab-iothrottle/io.max", "8:0 rbps=max wbps=1048576 riops=max wiops=max\n")
	ws("lab-iothrottle/io.stat", "8:0 rbytes=0 wbytes=0 rios=0 wios=0\n")
	ws("lab-iothrottle/io.pressure", "some avg10=75.13 avg60=44.05 avg300=45.06 total=1\nfull avg10=75.00 avg60=44.00 avg300=45.00 total=1\n")
	ws("lab-iothrottle/cgroup.procs", "77\n")
	ws("idle/io.max", "8:0 rbps=104857600 wbps=max riops=max wiops=max\n") // a limit nobody is near
	ws("idle/io.stat", "8:0 rbytes=0 wbytes=0 rios=0 wios=0\n")
	ws("unlimited/io.max", "8:0 rbps=max wbps=max riops=max wiops=max\n")
	writeFile(t, env.ProcRoot, "77/comm", "dd\n")
	if err := os.MkdirAll(filepath.Join(env.SysRoot, "dev/block"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../devices/pci0000:00/host0/block/sda", filepath.Join(env.SysRoot, "dev/block/8:0")); err != nil {
		t.Fatal(err)
	}

	old := throttleWindow
	throttleWindow = 500 * time.Millisecond
	defer func() { throttleWindow = old }()
	go func() {
		time.Sleep(50 * time.Millisecond)
		ws("lab-iothrottle/io.stat", "8:0 rbytes=0 wbytes=524288 rios=0 wios=8\n") // 0.5 MB in ~0.5 s
	}()
	out := ioThrottledCgroups(context.Background(), env)
	for _, want := range []string{
		"/lab-iothrottle: sda wbps 1.0 MB/s limit, moving ",
		"io.pressure some avg10=75.13%",
		"[warn] at or stalled on its io.max limit",
		"processes: dd(77)",
		"/idle: sda rbps 100.0 MB/s limit, moving 0.0 MB/s (0% of it); io.pressure some avg10=0.00%",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Count(out, "[warn]") != 1 || strings.Contains(out, "unlimited") {
		t.Errorf("only lab-iothrottle should warn, unlimited not listed:\n%s", out)
	}
	if strings.Index(out, "/lab-iothrottle") > strings.Index(out, "/idle") {
		t.Errorf("warned cgroup must come first:\n%s", out)
	}
}

func TestIOThrottledCgroupsNone(t *testing.T) {
	env := testEnv(t, &fakeRunner{out: map[string]CmdResult{}})
	if out := ioThrottledCgroups(context.Background(), env); out != "" {
		t.Errorf("no cgroup v2: want empty, got %q", out)
	}
	writeFile(t, env.SysRoot, "fs/cgroup/cgroup.controllers", "io\n")
	writeFile(t, env.SysRoot, "fs/cgroup/a/io.max", "8:0 rbps=max wbps=max riops=max wiops=max\n")
	if out := ioThrottledCgroups(context.Background(), env); !strings.Contains(out, "none set") {
		t.Errorf("want none set, got %q", out)
	}
}
