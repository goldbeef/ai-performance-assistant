package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// cpu_irq: where interrupt and softirq work lands, and whether CPUs run below
// their rated frequency. Two snapshots of /proc/interrupts, /proc/softirqs and
// /proc/stat; NIC queue, IRQ affinity and RPS settings; cpufreq and thermal
// counters. File reads only.

type irqRow struct {
	id, name string
	counts   []int64
}

var irqTriggerRe = regexp.MustCompile(`(?i)(edge|level|fasteoi)$`)

// parseInterrupts returns the CPU count and one row per interrupt line.
func parseInterrupts(text string) (int, []irqRow) {
	lines := strings.Split(text, "\n")
	if len(lines) == 0 {
		return 0, nil
	}
	ncpu := len(strings.Fields(lines[0]))
	var rows []irqRow
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasSuffix(f[0], ":") {
			continue
		}
		r := irqRow{id: strings.TrimSuffix(f[0], ":")}
		i := 1
		for ; i < len(f) && i <= ncpu; i++ {
			v, err := strconv.ParseInt(f[i], 10, 64)
			if err != nil {
				break
			}
			r.counts = append(r.counts, v)
		}
		if len(r.counts) != ncpu {
			continue // ERR:/MIS: single totals
		}
		desc := f[i:]
		r.name = strings.Join(desc, " ")
		for j := len(desc) - 1; j >= 0; j-- {
			if irqTriggerRe.MatchString(desc[j]) {
				if j+1 < len(desc) {
					r.name = strings.Join(desc[j+1:], " ")
				}
				break
			}
		}
		rows = append(rows, r)
	}
	return ncpu, rows
}

// parseSoftirqs returns per-type per-CPU counts.
func parseSoftirqs(text string) map[string][]int64 {
	m := map[string][]int64{}
	for _, line := range strings.Split(text, "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasSuffix(f[0], ":") {
			continue
		}
		var v []int64
		for _, x := range f[1:] {
			n, _ := strconv.ParseInt(x, 10, 64)
			v = append(v, n)
		}
		m[strings.TrimSuffix(f[0], ":")] = v
	}
	return m
}

// cpuTimes holds per-CPU jiffies from /proc/stat.
type cpuTimes struct{ total, idle, irq, soft int64 }

func parseProcStatCPUs(text string) map[int]cpuTimes {
	m := map[int]cpuTimes{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 || !strings.HasPrefix(f[0], "cpu") || f[0] == "cpu" {
			continue
		}
		n, err := strconv.Atoi(f[0][3:])
		if err != nil {
			continue
		}
		var t cpuTimes
		for i := 1; i < len(f) && i <= 8; i++ {
			v, _ := strconv.ParseInt(f[i], 10, 64)
			t.total += v
		}
		t.idle = atoi64(f[4]) + atoi64(f[5])
		t.irq, t.soft = atoi64(f[6]), atoi64(f[7])
		m[n] = t
	}
	return m
}

func atoi64(s string) int64 { v, _ := strconv.ParseInt(s, 10, 64); return v }

type irqSnap struct {
	at       time.Time
	ncpu     int
	irqs     []irqRow
	softirqs map[string][]int64
	cpus     map[int]cpuTimes
}

func takeIRQSnap(proc string) (irqSnap, error) {
	s := irqSnap{at: time.Now()}
	data, err := os.ReadFile(filepath.Join(proc, "interrupts"))
	if err != nil {
		return s, err
	}
	s.ncpu, s.irqs = parseInterrupts(string(data))
	if data, err := os.ReadFile(filepath.Join(proc, "softirqs")); err == nil {
		s.softirqs = parseSoftirqs(string(data))
	}
	if data, err := os.ReadFile(filepath.Join(proc, "stat")); err == nil {
		s.cpus = parseProcStatCPUs(string(data))
	}
	return s, nil
}

// perCPUIRQs are interrupts that every CPU handles for itself (timers,
// inter-processor interrupts); their distribution says nothing about balance.
var perCPUIRQRe = regexp.MustCompile(`(?i)^(LOC|RES|CAL|TLB|IWI|PMI|SPU|NMI|MCE|MCP|THR|TRM|DFR|HYP|HRE|HVS|PIN|NPI|PIW|PLT|IPI\d*)$|arch_timer|local timer|timer$`)

func share(v []int64) (top int, frac float64, total int64) {
	for i, x := range v {
		total += x
		if x > v[top] {
			top = i
		}
	}
	if total > 0 {
		frac = float64(v[top]) / float64(total)
	}
	return
}

func delta(a, b []int64) []int64 {
	out := make([]int64, len(b))
	for i := range b {
		if i < len(a) {
			out[i] = max(0, b[i]-a[i])
		} else {
			out[i] = b[i]
		}
	}
	return out
}

// nicQueues describes a network interface's receive queues and RPS.
type nicQueues struct {
	name  string
	rx    int
	rpsOn int // queues with a non-zero rps_cpus mask
	masks []string
	irqs  []string
	affin []string // affinity lists of its IRQs
}

func readNICQueues(e *Env, irqs []irqRow) []nicQueues {
	var out []nicQueues
	for _, i := range listIfaces(e.SysRoot) {
		if !i.physical {
			continue
		}
		q := nicQueues{name: i.name}
		ents, _ := os.ReadDir(filepath.Join(e.SysRoot, "class", "net", i.name, "queues"))
		for _, ent := range ents {
			if !strings.HasPrefix(ent.Name(), "rx-") {
				continue
			}
			q.rx++
			data, _ := os.ReadFile(filepath.Join(e.SysRoot, "class", "net", i.name, "queues", ent.Name(), "rps_cpus"))
			if m := strings.TrimSpace(string(data)); strings.Trim(m, "0,") != "" {
				q.rpsOn++
				q.masks = append(q.masks, m)
			}
		}
		nameRe := regexp.MustCompile(`(^|[\s,:])` + regexp.QuoteMeta(i.name) + `($|[-_\s,:@])`)
		for _, r := range irqs {
			if nameRe.MatchString(r.name) {
				q.irqs = append(q.irqs, r.id)
				aff, _ := os.ReadFile(filepath.Join(e.ProcRoot, "irq", r.id, "smp_affinity_list"))
				q.affin = append(q.affin, strings.TrimSpace(string(aff)))
			}
		}
		out = append(out, q)
	}
	// Loopback has no IRQ, but an RPS mask on lo steers all local receive
	// processing to the CPUs in the mask.
	if data, err := os.ReadFile(filepath.Join(e.SysRoot, "class", "net", "lo", "queues", "rx-0", "rps_cpus")); err == nil {
		if m := strings.TrimSpace(string(data)); strings.Trim(m, "0,") != "" {
			out = append(out, nicQueues{name: "lo", rx: 1, rpsOn: 1, masks: []string{m}})
		}
	}
	return out
}

func irqbalanceRunning(proc string) bool {
	ents, _ := os.ReadDir(proc)
	for _, ent := range ents {
		if _, err := strconv.Atoi(ent.Name()); err != nil {
			continue
		}
		if c, err := os.ReadFile(filepath.Join(proc, ent.Name(), "comm")); err == nil && strings.TrimSpace(string(c)) == "irqbalance" {
			return true
		}
	}
	return false
}

func cpuIRQ(ctx context.Context, e *Env, in Input) (string, error) {
	before, err := takeIRQSnap(e.ProcRoot)
	if err != nil {
		return "", fmt.Errorf("cannot read /proc/interrupts: %w", err)
	}
	if err := waitFn(ctx, time.Duration(in.Duration)*time.Second); err != nil {
		return "", err
	}
	after, err := takeIRQSnap(e.ProcRoot)
	if err != nil {
		return "", err
	}
	dur := max(float64(in.Duration), 1)
	if el := after.at.Sub(before.at).Seconds(); el > dur {
		dur = el
	}
	var signals []string
	warn := func(f string, a ...any) { signals = append(signals, "[warn] "+fmt.Sprintf(f, a...)) }
	info := func(f string, a ...any) { signals = append(signals, "[info] "+fmt.Sprintf(f, a...)) }

	ncpu := after.ncpu
	var b strings.Builder

	// Per-CPU time in hardirq / softirq.
	type cpuUse struct {
		cpu             int
		busy, irq, soft float64
	}
	var uses []cpuUse
	for c := 0; c < ncpu; c++ {
		a, ok1 := before.cpus[c]
		z, ok2 := after.cpus[c]
		if !ok1 || !ok2 || z.total <= a.total {
			continue
		}
		dt := float64(z.total - a.total)
		uses = append(uses, cpuUse{c, 100 * (dt - float64(z.idle-a.idle)) / dt, 100 * float64(z.irq-a.irq) / dt, 100 * float64(z.soft-a.soft) / dt})
	}
	softOf := map[int]float64{}
	busyOf := map[int]float64{}
	for _, u := range uses {
		softOf[u.cpu] = u.soft + u.irq
		busyOf[u.cpu] = u.busy
	}

	// Softirqs by type.
	type sirq struct {
		name  string
		d     []int64
		total int64
		top   int
		frac  float64
	}
	var sirqs []sirq
	for name, v := range after.softirqs {
		d := delta(before.softirqs[name], v)
		top, frac, total := share(d)
		if total == 0 {
			continue
		}
		sirqs = append(sirqs, sirq{name, d, total, top, frac})
	}
	sort.Slice(sirqs, func(i, j int) bool { return sirqs[i].total > sirqs[j].total })

	// Hardware interrupts.
	prev := map[string][]int64{}
	for _, r := range before.irqs {
		prev[r.id] = r.counts
	}
	type hirq struct {
		row   irqRow
		d     []int64
		total int64
		top   int
		frac  float64
	}
	var hirqs []hirq
	for _, r := range after.irqs {
		d := delta(prev[r.id], r.counts)
		top, frac, total := share(d)
		if total == 0 {
			continue
		}
		hirqs = append(hirqs, hirq{r, d, total, top, frac})
	}
	sort.Slice(hirqs, func(i, j int) bool { return hirqs[i].total > hirqs[j].total })

	nics := readNICQueues(e, after.irqs)
	balance := irqbalanceRunning(e.ProcRoot)

	// Signals: one CPU drowning in interrupt work.
	if ncpu > 1 {
		for _, u := range uses {
			if u.soft+u.irq < 30 {
				continue
			}
			var parts []string
			for _, s := range sirqs {
				if s.top == u.cpu || s.d[u.cpu]*5 >= s.total {
					parts = append(parts, fmt.Sprintf("%s %.0f/s", s.name, float64(s.d[u.cpu])/dur))
				}
				if len(parts) == 3 {
					break
				}
			}
			level := warn
			if u.soft+u.irq < 50 {
				level = info
			}
			level("CPU%d spends %.0f%% of its time in interrupt handling (softirq %.0f%%, hardirq %.0f%%); main softirqs on it: %s. Work queued behind it (packets, timers, tasks pinned there) waits.", u.cpu, u.soft+u.irq, u.soft, u.irq, strings.Join(parts, ", "))
		}
		for _, s := range sirqs {
			rate := float64(s.total) / dur
			if (s.name != "NET_RX" && s.name != "NET_TX" && s.name != "BLOCK") || rate < 1000 || (s.frac < 0.7 && !(s.frac >= 0.5 && softOf[s.top] >= 30)) {
				continue
			}
			hot := softOf[s.top]
			msg := fmt.Sprintf("%s softirqs concentrated on CPU%d: %.0f%% of %.0f/s (that CPU: %.0f%% in irq/softirq, %.0f%% busy).", s.name, s.top, 100*s.frac, rate, hot, busyOf[s.top])
			if s.name == "NET_RX" {
				irqRate := map[string]float64{}
				for _, h := range hirqs {
					irqRate[h.row.id] = float64(h.total) / dur
				}
				msg += " " + netRXAdvice(nics, balance, irqRate)
			}
			if hot >= 30 {
				warn("%s", msg)
			} else {
				info("%s", msg)
			}
		}
		for _, h := range hirqs {
			rate := float64(h.total) / dur
			if rate < 1000 || h.frac < 0.8 || perCPUIRQRe.MatchString(h.row.id) || perCPUIRQRe.MatchString(h.row.name) {
				continue
			}
			aff, _ := os.ReadFile(filepath.Join(e.ProcRoot, "irq", h.row.id, "smp_affinity_list"))
			msg := fmt.Sprintf("IRQ %s (%s) %.0f/s, %.0f%% on CPU%d (smp_affinity_list %s).", h.row.id, h.row.name, rate, 100*h.frac, h.top, strings.TrimSpace(string(aff)))
			if softOf[h.top] >= 30 {
				warn("%s That CPU spends %.0f%% in interrupt handling: spread this device's queues/IRQs over more CPUs.", msg, softOf[h.top])
			} else {
				info("%s A single IRQ always lands on one CPU at a time; it only matters if that CPU is saturated.", msg)
			}
		}
	}
	for _, q := range nics {
		if q.rx == 1 && q.rpsOn == 0 && ncpu > 1 {
			info("%s has a single receive queue and RPS is off: all its receive processing runs on one CPU at a time. Fine at low packet rates; at high rates enable RPS (/sys/class/net/%s/queues/rx-0/rps_cpus) or use a multi-queue NIC.", q.name, q.name)
		}
	}

	freqSection, freqSignals := cpuFreq(e, busyOf)
	signals = append(signals, freqSignals...)

	fmt.Fprintf(&b, "Sampled /proc/interrupts, /proc/softirqs and /proc/stat over %.0fs on %d CPUs. irqbalance running: %v.\n\n## Signals\n", dur, ncpu, balance)
	if len(signals) == 0 {
		b.WriteString("[ok] interrupt work is spread over the CPUs and no CPU is saturated by it; no frequency throttling found.\n")
	}
	sort.SliceStable(signals, func(i, j int) bool {
		return strings.HasPrefix(signals[i], "[warn]") && !strings.HasPrefix(signals[j], "[warn]")
	})
	for _, s := range signals {
		b.WriteString(s + "\n")
	}

	b.WriteString("\n## Per-CPU interrupt time\n")
	fmt.Fprintf(&b, "%-6s %6s %8s %9s\n", "CPU", "BUSY%", "HARDIRQ%", "SOFTIRQ%")
	for _, u := range uses {
		fmt.Fprintf(&b, "CPU%-3d %6.1f %8.1f %9.1f\n", u.cpu, u.busy, u.irq, u.soft)
	}

	b.WriteString("\n## Softirqs per second by CPU\n")
	fmt.Fprintf(&b, "%-9s %9s %5s", "TYPE", "TOTAL/s", "TOP")
	for c := 0; c < ncpu && c < 16; c++ {
		fmt.Fprintf(&b, " %8s", fmt.Sprintf("CPU%d", c))
	}
	b.WriteString("\n")
	for _, s := range sirqs {
		fmt.Fprintf(&b, "%-9s %9.0f %4.0f%%", s.name, float64(s.total)/dur, 100*s.frac)
		for c := 0; c < len(s.d) && c < 16; c++ {
			fmt.Fprintf(&b, " %8.0f", float64(s.d[c])/dur)
		}
		b.WriteString("\n")
	}
	if ncpu > 16 {
		b.WriteString("(only the first 16 CPUs shown; TOP is the busiest CPU's share)\n")
	}

	b.WriteString("\n## Busiest hardware interrupts\n")
	fmt.Fprintf(&b, "%-6s %-32s %9s %6s %5s  %s\n", "IRQ", "DEVICE", "PER_SEC", "TOP", "CPU", "AFFINITY")
	for i, h := range hirqs {
		if i >= 12 {
			break
		}
		aff, _ := os.ReadFile(filepath.Join(e.ProcRoot, "irq", h.row.id, "smp_affinity_list"))
		a := strings.TrimSpace(string(aff))
		if a == "" {
			a = "-"
		}
		name := h.row.name
		if len(name) > 32 {
			name = name[:31] + "…"
		}
		fmt.Fprintf(&b, "%-6s %-32s %9.0f %5.0f%% %5d  %s\n", h.row.id, name, float64(h.total)/dur, 100*h.frac, h.top, a)
	}

	if len(nics) > 0 {
		b.WriteString("\n## NIC receive queues\n")
		for _, q := range nics {
			fmt.Fprintf(&b, "%s: %d rx queue(s), RPS on %d of them (rps_cpus %s), IRQs %s (affinity %s)\n", q.name, q.rx, q.rpsOn, orDash(strings.Join(q.masks, ",")), orDash(strings.Join(q.irqs, ",")), orDash(strings.Join(q.affin, " | ")))
		}
	}
	b.WriteString("\n" + freqSection)
	return b.String(), nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// netRXAdvice lists likely causes of NET_RX concentration. A NIC whose
// interrupts are rare carries little traffic and is left out.
func netRXAdvice(nics []nicQueues, balance bool, irqRate map[string]float64) string {
	var parts []string
	for _, q := range nics {
		if len(q.irqs) > 0 {
			rate := 0.0
			for _, id := range q.irqs {
				rate += irqRate[id]
			}
			if rate < 500 {
				continue
			}
		}
		switch {
		case q.rx <= 1 && q.rpsOn == 0:
			parts = append(parts, fmt.Sprintf("%s has 1 rx queue and RPS off (enable RPS/RFS or use multiple queues)", q.name))
		case q.rx > 1 && len(q.affin) > 0 && allSame(q.affin):
			parts = append(parts, fmt.Sprintf("%s has %d rx queues but all its IRQs have affinity %s (spread them)", q.name, q.rx, q.affin[0]))
		case q.rpsOn > 0 && len(q.masks) > 0 && rpsSingleCPU(q.masks):
			parts = append(parts, fmt.Sprintf("%s steers receive processing to a single CPU with RPS (rps_cpus %s): widen the mask or clear it", q.name, strings.Join(q.masks, ",")))
		case q.rpsOn > 0:
			parts = append(parts, fmt.Sprintf("%s has RPS enabled (rps_cpus %s): check the masks", q.name, strings.Join(q.masks, ",")))
		}
	}
	if !balance {
		parts = append(parts, "irqbalance is not running")
	}
	if len(parts) == 0 {
		return "Loopback traffic is processed on the CPU that sends it, and RPS masks (also on lo) steer receive work; check /sys/class/net/*/queues/rx-*/rps_cpus."
	}
	return "Likely causes: " + strings.Join(parts, "; ") + ". RPS masks (also on lo) steer receive work: check /sys/class/net/*/queues/rx-*/rps_cpus."
}

func allSame(xs []string) bool {
	for _, x := range xs {
		if x != xs[0] {
			return false
		}
	}
	return true
}

// cpuFreq reports cpufreq and thermal state. busy maps CPU -> busy%.
func cpuFreq(e *Env, busy map[int]float64) (string, []string) {
	var signals []string
	base := filepath.Join(e.SysRoot, "devices", "system", "cpu")
	cpus, _ := filepath.Glob(filepath.Join(base, "cpu[0-9]*"))
	type fq struct {
		cpu                       int
		cur, max, capMax          int64
		gov, driver               string
		coreThrottle, pkgThrottle int64
		hasThrottle               bool
	}
	var fqs []fq
	for _, d := range cpus {
		n, err := strconv.Atoi(strings.TrimPrefix(filepath.Base(d), "cpu"))
		if err != nil {
			continue
		}
		cf := filepath.Join(d, "cpufreq")
		if _, err := os.Stat(cf); err != nil {
			continue
		}
		rd := func(p string) string { b, _ := os.ReadFile(filepath.Join(cf, p)); return strings.TrimSpace(string(b)) }
		x := fq{cpu: n, cur: atoi64(rd("scaling_cur_freq")), max: atoi64(rd("cpuinfo_max_freq")), capMax: atoi64(rd("scaling_max_freq")), gov: rd("scaling_governor"), driver: rd("scaling_driver")}
		if c, err := os.ReadFile(filepath.Join(d, "thermal_throttle", "core_throttle_count")); err == nil {
			x.hasThrottle = true
			x.coreThrottle = atoi64(strings.TrimSpace(string(c)))
			p, _ := os.ReadFile(filepath.Join(d, "thermal_throttle", "package_throttle_count"))
			x.pkgThrottle = atoi64(strings.TrimSpace(string(p)))
		}
		fqs = append(fqs, x)
	}
	sort.Slice(fqs, func(i, j int) bool { return fqs[i].cpu < fqs[j].cpu })

	var b strings.Builder
	b.WriteString("## CPU frequency\n")
	if len(fqs) == 0 {
		b.WriteString("No cpufreq interface (typical inside a VM or container, or the driver is not loaded): the guest cannot see frequency scaling or thermal throttling. Check on the host / hypervisor; inside a VM, CPU contention from the host shows up as %steal (mpstat).\n")
		return b.String(), nil
	}
	govs := map[string]int{}
	var slowBusy []string
	var capped []string
	var throttled, throttleBoot int64
	for _, x := range fqs {
		govs[x.gov+"/"+x.driver]++
		if x.max > 0 && x.capMax > 0 && x.capMax*10 < x.max*9 {
			capped = append(capped, fmt.Sprintf("CPU%d max %s of %s", x.cpu, mhz(x.capMax), mhz(x.max)))
		}
		if bz, ok := busy[x.cpu]; ok && bz >= 50 && x.max > 0 && x.cur > 0 && x.cur*10 < x.max*7 {
			slowBusy = append(slowBusy, fmt.Sprintf("CPU%d %.0f%% busy at %s of %s", x.cpu, bz, mhz(x.cur), mhz(x.max)))
		}
		throttleBoot += x.coreThrottle
		throttled += x.pkgThrottle
	}
	for k, n := range govs {
		gov, driver, _ := strings.Cut(k, "/")
		switch {
		case gov == "powersave" && !strings.Contains(driver, "pstate"):
			signals = append(signals, fmt.Sprintf("[warn] %d CPU(s) use the powersave governor with %s: they are pinned to the lowest frequency. Use performance or schedutil/ondemand.", n, driver))
		case gov == "conservative":
			signals = append(signals, fmt.Sprintf("[info] %d CPU(s) use the conservative governor: frequency ramps up slowly, which hurts bursty latency.", n))
		}
	}
	if len(capped) > 0 {
		signals = append(signals, "[warn] scaling_max_freq is capped below the CPU's maximum: "+strings.Join(firstN(capped, 4), "; ")+". Something (tuned profile, power policy, thermal daemon) limits the frequency.")
	}
	if len(slowBusy) > 0 {
		signals = append(signals, "[warn] busy CPUs run well below their maximum frequency: "+strings.Join(firstN(slowBusy, 4), "; ")+". Thermal or power-limit throttling (or a power-saving policy) is slowing compute.")
	}
	if throttleBoot > 0 || throttled > 0 {
		signals = append(signals, fmt.Sprintf("[info] thermal throttling events since boot: core %d, package %d (thermal_throttle counters). Compare over time; rising counts during the problem mean the CPU overheats.", throttleBoot, throttled))
	}
	if data, err := os.ReadFile(filepath.Join(base, "intel_pstate", "no_turbo")); err == nil && strings.TrimSpace(string(data)) == "1" {
		signals = append(signals, "[info] intel_pstate no_turbo=1: turbo boost is disabled.")
	}
	maxTemp, zone := readMaxTemp(e.SysRoot)
	if maxTemp >= 90 {
		signals = append(signals, fmt.Sprintf("[warn] thermal zone %s at %.0f°C: at or near throttling temperature.", zone, maxTemp))
	}

	fmt.Fprintf(&b, "%-6s %10s %10s %10s %-12s %s\n", "CPU", "CUR_MHZ", "MAX_MHZ", "LIMIT_MHZ", "GOVERNOR", "DRIVER")
	for i, x := range fqs {
		if i >= 16 {
			fmt.Fprintf(&b, "(%d more CPUs)\n", len(fqs)-16)
			break
		}
		fmt.Fprintf(&b, "CPU%-3d %10s %10s %10s %-12s %s\n", x.cpu, mhz(x.cur), mhz(x.max), mhz(x.capMax), x.gov, x.driver)
	}
	if maxTemp > 0 {
		fmt.Fprintf(&b, "Hottest thermal zone: %s %.0f°C\n", zone, maxTemp)
	}
	return b.String(), signals
}

func mhz(khz int64) string {
	if khz <= 0 {
		return "-"
	}
	return strconv.FormatInt(khz/1000, 10)
}

func firstN(xs []string, n int) []string {
	if len(xs) > n {
		return append(xs[:n:n], fmt.Sprintf("(+%d more)", len(xs)-n))
	}
	return xs
}

func readMaxTemp(sysRoot string) (float64, string) {
	zones, _ := filepath.Glob(filepath.Join(sysRoot, "class", "thermal", "thermal_zone*"))
	best, name := 0.0, ""
	for _, z := range zones {
		t, err := os.ReadFile(filepath.Join(z, "temp"))
		if err != nil {
			continue
		}
		v := float64(atoi64(strings.TrimSpace(string(t)))) / 1000
		if v > best {
			best = v
			ty, _ := os.ReadFile(filepath.Join(z, "type"))
			name = strings.TrimSpace(string(ty))
		}
	}
	return best, name
}

// rpsSingleCPU reports whether every RPS mask selects exactly one CPU.
func rpsSingleCPU(masks []string) bool {
	for _, m := range masks {
		bits := 0
		for _, c := range strings.ReplaceAll(m, ",", "") {
			v, err := strconv.ParseUint(string(c), 16, 8)
			if err != nil {
				return false
			}
			for ; v > 0; v &= v - 1 {
				bits++
			}
		}
		if bits != 1 {
			return false
		}
	}
	return true
}
