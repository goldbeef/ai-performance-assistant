package tools

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestThrottledCgroups(t *testing.T) {
	env := testEnv(t, &fakeRunner{out: map[string]CmdResult{}})
	ws := func(name, data string) { writeFile(t, env.SysRoot, "fs/cgroup/"+name, data) }
	stat := func(thr, thrUs, use int) string {
		return "usage_usec " + strconv.Itoa(use) + "\nnr_periods 100\nnr_throttled " + strconv.Itoa(thr) + "\nthrottled_usec " + strconv.Itoa(thrUs) + "\n"
	}
	ws("cgroup.controllers", "cpu memory io\n")
	ws("cpu.stat", "usage_usec 1000\n")
	ws("lab-throttle/cpu.max", "20000 100000\n")
	ws("lab-throttle/cpu.stat", stat(50, 4000000, 1000000))
	ws("lab-throttle/cgroup.procs", "42\n")
	ws("idle.slice/cpu.stat", stat(7, 100, 5000)) // throttled long ago, not now
	writeFile(t, env.ProcRoot, "42/comm", "stress-ng-cpu\n")

	old := throttleWindow
	throttleWindow = 300 * time.Millisecond
	defer func() { throttleWindow = old }()
	go func() {
		time.Sleep(50 * time.Millisecond)
		ws("lab-throttle/cpu.stat", stat(53, 4240000, 1060000))
	}()
	out := throttledCgroups(context.Background(), env)
	for _, want := range []string{`/lab-throttle: cpu.max "20000 100000", throttled in 3 periods`, "stress-ng-cpu(42)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "idle.slice") {
		t.Errorf("a cgroup not throttled in the window is listed:\n%s", out)
	}
}

func TestThrottledCgroupsNone(t *testing.T) {
	env := testEnv(t, &fakeRunner{out: map[string]CmdResult{}})
	old := throttleWindow
	throttleWindow = time.Millisecond
	defer func() { throttleWindow = old }()
	if out := throttledCgroups(context.Background(), env); out != "" {
		t.Errorf("no cgroup v2: want empty, got %q", out)
	}
	writeFile(t, env.SysRoot, "fs/cgroup/cgroup.controllers", "cpu\n")
	writeFile(t, env.SysRoot, "fs/cgroup/a/cpu.stat", "nr_throttled 5\n")
	if out := throttledCgroups(context.Background(), env); !strings.Contains(out, "none") {
		t.Errorf("want none, got %q", out)
	}
}
