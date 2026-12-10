package tools

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLockWaiters(t *testing.T) {
	env := testEnv(t, &fakeRunner{out: map[string]CmdResult{}})
	task := func(pid string, tid int, wchan string, sw int) {
		dir := pid + "/task/" + strconv.Itoa(tid) + "/"
		writeFile(t, env.ProcRoot, dir+"wchan", wchan)
		writeFile(t, env.ProcRoot, dir+"status", "Name:\tx\nState:\tS (sleeping)\nvoluntary_ctxt_switches:\t"+strconv.Itoa(sw)+"\nnonvoluntary_ctxt_switches:\t3\n")
	}
	// 100: contended lock, 8 threads: 6 futex waiters, 1 sleeping holder, 1 running.
	// 200: idle pool, all on futexes, no switching.
	// 300: busy but only 2 threads: below lockMinThreads, never read.
	// 400: switches often but its threads wait in epoll, not on futexes.
	// 500: busy runtime, half its threads parked on futexes (below 3/4).
	set := func(sw int) {
		for i := 0; i < 6; i++ {
			task("100", 100+i, "futex_wait_queue", sw)
			w := "ep_poll"
			if i%2 == 0 {
				w = "futex_wait_queue"
			}
			task("500", 500+i, w, sw)
		}
		task("100", 106, "hrtimer_nanosleep", sw)
		task("100", 107, "0", sw)
		for i := 0; i < 5; i++ {
			task("200", 200+i, "futex_wait_queue", 7)
			task("400", 400+i, "do_epoll_wait", sw)
		}
		task("300", 300, "futex_wait_queue", sw)
		task("300", 301, "futex_wait_queue", sw)
	}
	writeFile(t, env.ProcRoot, "100/comm", "lab-lockconvoy\n")
	set(10)

	old := throttleWindow
	throttleWindow = 300 * time.Millisecond
	defer func() { throttleWindow = old }()
	go func() {
		time.Sleep(50 * time.Millisecond)
		set(40) // +30 per thread in 0.3 s: 800/s for 8 threads
	}()
	out := lockWaiters(context.Background(), env)
	want := "lab-lockconvoy(100): 8 threads, 6 waiting on a futex, "
	if !strings.Contains(out, want) || !strings.Contains(out, "other threads: 1 hrtimer_nanosleep, 1 running") {
		t.Errorf("missing %q and the other threads in:\n%s", want, out)
	}
	for _, pid := range []string{"(200)", "(300)", "(400)", "(500)"} {
		if strings.Contains(out, pid) {
			t.Errorf("%s should not be listed:\n%s", pid, out)
		}
	}
}

func TestLockWaitersNone(t *testing.T) {
	env := testEnv(t, &fakeRunner{out: map[string]CmdResult{}})
	old := throttleWindow
	throttleWindow = time.Millisecond
	defer func() { throttleWindow = old }()
	if out := lockWaiters(context.Background(), env); !strings.Contains(out, "none") {
		t.Errorf("want none, got %q", out)
	}
}

func TestVoluntarySwitches(t *testing.T) {
	env := testEnv(t, &fakeRunner{out: map[string]CmdResult{}})
	writeFile(t, env.ProcRoot, "s", "Name:\tx\nnonvoluntary_ctxt_switches:\t9\nvoluntary_ctxt_switches:\t1234\n")
	if v, ok := voluntarySwitches(env.ProcRoot + "/s"); !ok || v != 1234 {
		t.Errorf("got %d %v, want 1234 (not the nonvoluntary line)", v, ok)
	}
}
