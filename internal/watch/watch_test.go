package watch

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/goldbeef/ai-performance-assistant/internal/tools"
)

type fakeHost struct {
	t         *testing.T
	proc, sys string
}

func newFakeHost(t *testing.T) *fakeHost {
	d := t.TempDir()
	h := &fakeHost{t: t, proc: filepath.Join(d, "proc"), sys: filepath.Join(d, "sys")}
	for _, p := range []string{"pressure", "net/stat"} {
		os.MkdirAll(filepath.Join(h.proc, p), 0o755)
	}
	os.MkdirAll(filepath.Join(h.sys, "block", "sda"), 0o755)
	os.MkdirAll(filepath.Join(h.sys, "class", "net"), 0o755)
	return h
}

func (h *fakeHost) write(rel, content string) {
	if err := os.WriteFile(filepath.Join(h.proc, rel), []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// state sets every counter file. cpu = user, idle, iowait jiffies.
type state struct {
	user, idle, iowait uint64
	psiMem, psiCPU     int64 // total µs
	allocstall         int64
	memAvailKB         int64
	udpInErrors        int64
	retrans, outsegs   int64
	diskIOs, diskRwMs  uint64
}

func (h *fakeHost) set(s state) {
	h.write("stat", "cpu  "+itoa(s.user)+" 0 0 "+itoa(s.idle)+" "+itoa(s.iowait)+" 0 0 0 0 0\ncpu0 1 2 3 4 5 6 7 8\n")
	h.write("pressure/memory", "some avg10=0.00 avg60=0.00 avg300=0.00 total="+itoa(uint64(s.psiMem))+"\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
	h.write("pressure/cpu", "some avg10=0.00 avg60=0.00 avg300=0.00 total="+itoa(uint64(s.psiCPU))+"\n")
	h.write("vmstat", "allocstall_normal "+itoa(uint64(s.allocstall))+"\nallocstall_movable 0\npgscan_direct 0\noom_kill 0\nworkingset_refault_file 0\n")
	h.write("meminfo", "MemTotal:       1000000 kB\nMemFree: 1 kB\nMemAvailable:   "+itoa(uint64(s.memAvailKB))+" kB\n")
	h.write("net/snmp", "Tcp: RetransSegs OutSegs\nTcp: "+itoa(uint64(s.retrans))+" "+itoa(uint64(s.outsegs))+"\nUdp: InErrors SndbufErrors\nUdp: "+itoa(uint64(s.udpInErrors))+" 0\n")
	h.write("net/netstat", "TcpExt: ListenDrops\nTcpExt: 0\n")
	h.write("diskstats", "   8       0 sda "+itoa(s.diskIOs)+" 0 0 "+itoa(s.diskRwMs)+" 0 0 0 0 0 0 0 0 0 0 0\n   8       1 sda1 99 0 0 99999 0 0 0 0 0 0 0 0\n")
}

func itoa(v uint64) string { return strconv.FormatUint(v, 10) }

func (h *fakeHost) env() *tools.Env {
	e := tools.NewEnv()
	e.ProcRoot, e.SysRoot = h.proc, h.sys
	return e
}

func TestDerive(t *testing.T) {
	h := newFakeHost(t)
	h.set(state{user: 100, idle: 900, iowait: 0, memAvailKB: 500000, outsegs: 1000})
	a := readSnapshot(h.env())
	h.set(state{user: 150, idle: 930, iowait: 20, psiMem: 300000, allocstall: 7, memAvailKB: 40000,
		udpInErrors: 12, retrans: 20, outsegs: 1200, diskIOs: 10, diskRwMs: 2500})
	b := readSnapshot(h.env())
	b.at = a.at.Add(time.Second)
	m := derive(a, b).M
	want := map[string]float64{
		"cpu_util": 50, "cpu_iowait": 20, "psi_mem": 30, "allocstall": 7, "mem_avail": 4,
		"drop_udp": 12, "retrans": 20, "retrans_pct": 10, "disk_await": 250,
	}
	for k, v := range want {
		if got := m[k]; got < v-0.01 || got > v+0.01 {
			t.Errorf("%s = %v, want %v", k, got, v)
		}
	}
	// sda1 is a partition (no /sys/block/sda1) and must be ignored.
	if len(b.disks) != 1 {
		t.Errorf("disks = %v, want only sda", b.disks)
	}
}

func TestRetransPctNeedsTraffic(t *testing.T) {
	h := newFakeHost(t)
	h.set(state{outsegs: 10})
	a := readSnapshot(h.env())
	h.set(state{retrans: 3, outsegs: 20})
	b := readSnapshot(h.env())
	b.at = a.at.Add(time.Second)
	if _, ok := derive(a, b).M["retrans_pct"]; ok {
		t.Error("retrans_pct should be absent at 10 segments/s")
	}
}

func TestWatcherFiresOncePerEpisode(t *testing.T) {
	rules := []Rule{
		{Name: "mem_pressure", Metric: "psi_mem", Threshold: 10, Sustain: 2, Desc: "mem"},
		{Name: "low_memory", Metric: "mem_avail", Threshold: 5, Below: true, Sustain: 1, Desc: "low", Disabled: true},
	}
	w := &Watcher{Rules: rules, Before: 3}
	base := time.Now()
	//          stalled ×4,   clear ×2,   stalled ×3
	series := []float64{50, 50, 50, 50, 0, 0, 30, 9, 40, 40}
	var got []Event
	for i, v := range series {
		got = append(got, w.observe(Point{At: base.Add(time.Duration(i) * time.Second), M: map[string]float64{"psi_mem": v, "mem_avail": 1}})...)
	}
	// Fires at index 1 (2nd stalled sample) and index 9; index 6 alone
	// is broken by 9 at index 7, so it does not reach Sustain.
	if len(got) != 2 {
		t.Fatalf("got %d events, want 2: %v", len(got), got)
	}
	if !got[0].At.Equal(base.Add(time.Second)) || !got[1].At.Equal(base.Add(9*time.Second)) {
		t.Errorf("event times = %v, %v", got[0].At, got[1].At)
	}
	ev := got[1]
	if len(ev.Before) != 3 || !ev.Before[2].At.Equal(ev.At) {
		t.Errorf("history should be the last 3 samples ending at the trigger, got %d", len(ev.Before))
	}
	if !strings.Contains(ev.Describe(), "psi_mem >= 10% for 2s") || !strings.Contains(ev.Describe(), "psi_mem = 40%") {
		t.Errorf("Describe() = %q", ev.Describe())
	}
	if n := len(w.Since(base.Add(7 * time.Second))); n != 2 {
		t.Errorf("Since = %d points, want 2", n)
	}
}

func TestWatcherRun(t *testing.T) {
	h := newFakeHost(t)
	h.set(state{memAvailKB: 10000}) // 1% available: low_memory fires on the first sample
	rules := []Rule{{Name: "low_memory", Metric: "mem_avail", Threshold: 5, Below: true, Sustain: 1}}
	w := &Watcher{Env: h.env(), Rules: rules, Interval: 10 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	events := make(chan Event, 1)
	done := make(chan error)
	go func() { done <- w.Run(ctx, events) }()
	select {
	case ev := <-events:
		if ev.Rule.Name != "low_memory" || ev.Value > 1.01 {
			t.Errorf("event = %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no event")
	}
	cancel()
	<-done
}

func TestApplyOverrides(t *testing.T) {
	rules, err := ApplyOverrides(DefaultRules(), []string{"mem_pressure=25:5", "drop_udp=off"})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		switch r.Name {
		case "mem_pressure":
			if r.Threshold != 25 || r.Sustain != 5 || r.Disabled {
				t.Errorf("mem_pressure = %+v", r)
			}
		case "drop_udp":
			if !r.Disabled {
				t.Error("drop_udp should be off")
			}
		}
	}
	for _, bad := range []string{"nope=1", "mem_pressure", "mem_pressure=x", "mem_pressure=1:0"} {
		if _, err := ApplyOverrides(DefaultRules(), []string{bad}); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
	if out := FormatRules(rules); !strings.Contains(out, "low_memory") || !strings.Contains(out, "mem_avail <= 5% for 5s") {
		t.Errorf("FormatRules:\n%s", out)
	}
}

func TestTimeline(t *testing.T) {
	base := time.Date(2026, 12, 5, 10, 0, 0, 0, time.Local)
	var pts []Point
	for i := 0; i < 100; i++ {
		m := map[string]float64{"cpu_util": 12.34, "psi_mem": 0, "mem_avail": 40, "drop_listen": 0}
		if i == 70 {
			m["drop_udp"] = 250
		}
		pts = append(pts, Point{At: base.Add(time.Duration(i) * time.Second), M: m})
	}
	mark := pts[70].At
	out := Timeline(pts, "psi_mem", mark, 0)
	if !strings.Contains(out, "drop_udp") || strings.Contains(out, "drop_listen") {
		t.Errorf("columns: want non-zero drop_udp, not all-zero drop_listen:\n%s", strings.SplitN(out, "\n", 2)[0])
	}
	if !strings.Contains(out, "10:01:10") || !strings.Contains(out, "<== trigger") {
		t.Error("trigger row not flagged")
	}
	short := Timeline(pts, "psi_mem", mark, 20)
	if !strings.Contains(short, "<== trigger") || !strings.Contains(short, "of 100 one-second samples shown") {
		t.Errorf("sampled timeline should keep the trigger row:\n%s", short)
	}
	if n := strings.Count(short, "\n"); n > 25 {
		t.Errorf("sampled timeline has %d lines", n)
	}
}

func TestCPUIRQMax(t *testing.T) {
	h := newFakeHost(t)
	stat := func(c0irq, c0soft, c1irq uint64, idle uint64) string {
		// user nice system idle iowait irq softirq steal
		return "cpu  0 0 0 0 0 0 0 0 0 0\n" +
			"cpu0 0 0 0 " + itoa(idle) + " 0 " + itoa(c0irq) + " " + itoa(c0soft) + " 0 0 0\n" +
			"cpu1 0 0 0 " + itoa(idle) + " 0 " + itoa(c1irq) + " 0 0 0 0\n"
	}
	h.set(state{})
	h.write("stat", stat(0, 0, 0, 0))
	a := readSnapshot(h.env())
	h.write("stat", stat(10, 70, 5, 20)) // CPU0 80/100 in irq, CPU1 5/25
	b := readSnapshot(h.env())
	b.at = a.at.Add(time.Second)
	if got := derive(a, b).M["cpu_irq_max"]; got != 80 {
		t.Fatalf("cpu_irq_max = %v, want 80", got)
	}
}
