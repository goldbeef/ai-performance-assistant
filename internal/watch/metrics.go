// Package watch samples cheap system counters every second, keeps a short
// history, and raises events when a rule's threshold is crossed for long
// enough. perfdiag watch turns those events into diagnoses.
package watch

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/goldbeef/ai-performance-assistant/internal/tools"
)

// snapshot holds cumulative counters at one instant.
type snapshot struct {
	at                           time.Time
	cpuTotal, cpuIdle, cpuIowait uint64 // jiffies
	cpuSteal                     uint64
	cpuIRQ                       map[int][2]uint64  // per CPU: total jiffies, irq+softirq jiffies
	psi                          map[string]float64 // "cpu", "memory", "memory_full", "io", "io_full": total stall µs
	vm                           map[string]int64
	memAvailPct                  float64
	net                          map[string]int64
	disks                        map[string]diskCounters
}

type diskCounters struct{ ios, rwMs, ioMs uint64 }

// Point is the derived metrics for one sampling interval.
type Point struct {
	At time.Time
	M  map[string]float64
}

// Metric describes a derived metric for display.
type Metric struct {
	Key, Label, Unit string
}

// Metrics lists every derived metric in display order.
var Metrics = []Metric{
	{"cpu_util", "CPU utilisation", "%"},
	{"cpu_iowait", "CPU iowait", "%"},
	{"cpu_steal", "CPU steal", "%"},
	{"cpu_irq_max", "busiest CPU in irq/softirq", "%"},
	{"psi_cpu", "PSI cpu some", "%"},
	{"psi_mem", "PSI memory some", "%"},
	{"psi_mem_full", "PSI memory full", "%"},
	{"psi_io", "PSI io some", "%"},
	{"psi_io_full", "PSI io full", "%"},
	{"mem_avail", "MemAvailable", "%"},
	{"allocstall", "direct reclaim stalls", "/s"},
	{"pgscan_direct", "pages scanned by direct reclaim", "/s"},
	{"refault", "page-cache refaults", "/s"},
	{"oom_kill", "OOM kills", ""},
	{"drop_nic", "NIC drops/errors", "/s"},
	{"drop_backlog", "softnet backlog drops", "/s"},
	{"drop_udp", "UDP buffer drops", "/s"},
	{"drop_listen", "TCP listen queue drops", "/s"},
	{"drop_tcpmem", "TCP receive-memory drops", "/s"},
	{"drop_conntrack", "conntrack drops", "/s"},
	{"retrans", "TCP retransmits", "/s"},
	{"retrans_pct", "TCP retransmission rate", "%"},
	{"disk_await", "max disk await", "ms"},
	{"disk_util", "max disk utilisation", "%"},
}

func metricInfo(key string) Metric {
	for _, m := range Metrics {
		if m.Key == key {
			return m
		}
	}
	return Metric{Key: key, Label: key}
}

func readSnapshot(e *tools.Env) snapshot {
	s := snapshot{at: time.Now(), psi: map[string]float64{}, vm: map[string]int64{}, disks: map[string]diskCounters{}, cpuIRQ: map[int][2]uint64{}}
	proc := e.ProcRoot

	if data, err := os.ReadFile(filepath.Join(proc, "stat")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) < 9 || !strings.HasPrefix(f[0], "cpu") {
				continue
			}
			var v [8]uint64
			var total uint64
			for i := range v {
				v[i], _ = strconv.ParseUint(f[i+1], 10, 64)
				total += v[i]
			}
			if f[0] == "cpu" {
				s.cpuTotal = total
				s.cpuIdle, s.cpuIowait, s.cpuSteal = v[3], v[4], v[7]
			} else if n, err := strconv.Atoi(f[0][3:]); err == nil {
				s.cpuIRQ[n] = [2]uint64{total, v[5] + v[6]}
			}
		}
	}
	for _, res := range []string{"cpu", "memory", "io"} {
		data, err := os.ReadFile(filepath.Join(proc, "pressure", res))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			key := res
			if f[0] == "full" {
				key += "_full"
			} else if f[0] != "some" {
				continue
			}
			for _, kv := range f[1:] {
				if v, ok := strings.CutPrefix(kv, "total="); ok {
					s.psi[key], _ = strconv.ParseFloat(v, 64)
				}
			}
		}
	}
	if data, err := os.ReadFile(filepath.Join(proc, "vmstat")); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) != 2 {
				continue
			}
			v, _ := strconv.ParseInt(f[1], 10, 64)
			switch {
			case strings.HasPrefix(f[0], "allocstall"):
				s.vm["allocstall"] += v
			case f[0] == "pgscan_direct", f[0] == "oom_kill":
				s.vm[f[0]] = v
			case f[0] == "workingset_refault_file", f[0] == "workingset_refault":
				s.vm["refault"] = max(s.vm["refault"], v)
			}
		}
	}
	if data, err := os.ReadFile(filepath.Join(proc, "meminfo")); err == nil {
		var total, avail float64
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			v, _ := strconv.ParseFloat(f[1], 64)
			switch f[0] {
			case "MemTotal:":
				total = v
			case "MemAvailable:":
				avail = v
			}
		}
		if total > 0 {
			s.memAvailPct = 100 * avail / total
		}
	}
	s.net = tools.NetDropCounters(e)
	if data, err := os.ReadFile(filepath.Join(proc, "diskstats")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) < 14 {
				continue
			}
			name := f[2]
			if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") || strings.HasPrefix(name, "zram") {
				continue
			}
			// Whole disks only: partitions have no /sys/block/<name>.
			if _, err := os.Stat(filepath.Join(e.SysRoot, "block", name)); err != nil {
				continue
			}
			u := func(i int) uint64 { v, _ := strconv.ParseUint(f[i], 10, 64); return v }
			s.disks[name] = diskCounters{ios: u(3) + u(7), rwMs: u(6) + u(10), ioMs: u(12)}
		}
	}
	return s
}

// derive computes per-interval metrics from two snapshots.
func derive(a, b snapshot) Point {
	p := Point{At: b.at, M: map[string]float64{}}
	sec := b.at.Sub(a.at).Seconds()
	if sec <= 0 {
		sec = 1
	}
	if dt := float64(b.cpuTotal - a.cpuTotal); b.cpuTotal > a.cpuTotal {
		idle := float64(b.cpuIdle - a.cpuIdle)
		iow := float64(b.cpuIowait - a.cpuIowait)
		p.M["cpu_util"] = 100 * (dt - idle - iow) / dt
		p.M["cpu_iowait"] = 100 * iow / dt
		p.M["cpu_steal"] = 100 * float64(b.cpuSteal-a.cpuSteal) / dt
	}
	// Interrupt work concentrated on one CPU barely moves the all-CPU
	// average, so track the busiest single CPU.
	if len(b.cpuIRQ) > 1 {
		hot := 0.0
		for c, bv := range b.cpuIRQ {
			if av, ok := a.cpuIRQ[c]; ok && bv[0] > av[0] && bv[1] >= av[1] {
				hot = max(hot, 100*float64(bv[1]-av[1])/float64(bv[0]-av[0]))
			}
		}
		p.M["cpu_irq_max"] = hot
	}
	for key, name := range map[string]string{"cpu": "psi_cpu", "memory": "psi_mem", "memory_full": "psi_mem_full", "io": "psi_io", "io_full": "psi_io_full"} {
		if bv, ok := b.psi[key]; ok {
			if av, ok := a.psi[key]; ok && bv >= av {
				p.M[name] = min(100, 100*(bv-av)/(sec*1e6))
			}
		}
	}
	p.M["mem_avail"] = b.memAvailPct
	rate := func(av, bv int64) float64 { return float64(max(0, bv-av)) / sec }
	p.M["allocstall"] = rate(a.vm["allocstall"], b.vm["allocstall"])
	p.M["pgscan_direct"] = rate(a.vm["pgscan_direct"], b.vm["pgscan_direct"])
	p.M["refault"] = rate(a.vm["refault"], b.vm["refault"])
	p.M["oom_kill"] = float64(max(0, b.vm["oom_kill"]-a.vm["oom_kill"]))
	for _, k := range []string{"nic", "backlog", "udp", "listen", "tcpmem", "conntrack"} {
		p.M["drop_"+k] = rate(a.net[k], b.net[k])
	}
	retr, out := rate(a.net["retrans"], b.net["retrans"]), rate(a.net["outsegs"], b.net["outsegs"])
	p.M["retrans"] = retr
	if out >= 100 && retr >= 5 { // too little traffic makes the ratio meaningless
		p.M["retrans_pct"] = 100 * retr / out
	}
	for name, d := range b.disks {
		o, ok := a.disks[name]
		if !ok {
			continue
		}
		if ios := d.ios - o.ios; ios > 0 {
			p.M["disk_await"] = max(p.M["disk_await"], float64(d.rwMs-o.rwMs)/float64(ios))
		}
		p.M["disk_util"] = max(p.M["disk_util"], min(100, 100*float64(d.ioMs-o.ioMs)/(sec*1000)))
	}
	return p
}
