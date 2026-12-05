package tools

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

const interruptsHead = "           CPU0       CPU1       CPU2       CPU3       \n"

func interrupts(nic [4]int64, timer int64) string {
	return interruptsHead +
		" 10:  " + join4([4]int64{timer, timer, timer, timer}) + "  GICv3  27 Level     arch_timer\n" +
		" 15:  " + join4(nic) + "  GICv3  34 Level     vmwgfx, eth0\n" +
		"IPI1:  " + join4([4]int64{9000000, 0, 0, 0}) + "  Function call interrupts\n" +
		"Err:          0\n"
}

func softirqs(netrx [4]int64, timer int64) string {
	return "                    CPU0       CPU1       CPU2       CPU3       \n" +
		"       TIMER:  " + join4([4]int64{timer, timer, timer, timer}) + "\n" +
		"      NET_RX:  " + join4(netrx) + "\n"
}

// procStat builds /proc/stat cpu lines: user system idle irq softirq per CPU.
func procStat(rows [4][3]int64) string {
	var b strings.Builder
	b.WriteString("cpu  0 0 0 0 0 0 0 0 0 0\n")
	for i, r := range rows {
		// user nice system idle iowait irq softirq steal
		b.WriteString("cpu" + itoa(int64(i)) + " " + itoa(r[0]) + " 0 0 " + itoa(r[1]) + " 0 0 " + itoa(r[2]) + " 0 0 0\n")
	}
	return b.String()
}

func join4(v [4]int64) string {
	var s []string
	for _, x := range v {
		s = append(s, itoa(x))
	}
	return strings.Join(s, "  ")
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }

func TestParseInterrupts(t *testing.T) {
	n, rows := parseInterrupts(interrupts([4]int64{5, 0, 0, 0}, 100))
	if n != 4 || len(rows) != 3 {
		t.Fatalf("ncpu %d rows %d", n, len(rows))
	}
	if rows[0].name != "arch_timer" || rows[1].name != "vmwgfx, eth0" || rows[2].id != "IPI1" || rows[2].name != "Function call interrupts" {
		t.Fatalf("%+v", rows)
	}
	x86 := "            CPU0       CPU1\n  24:      10   20   IR-PCI-MSI 524288-edge      eth0-TxRx-0\n LOC:   5   6   Local timer interrupts\n"
	_, rows = parseInterrupts(x86)
	if rows[0].name != "eth0-TxRx-0" || rows[0].counts[1] != 20 || rows[1].id != "LOC" {
		t.Fatalf("%+v", rows)
	}
}

func TestRPSSingleCPU(t *testing.T) {
	for m, want := range map[string]bool{"1": true, "00000000,00000004": true, "3": false, "f": false, "0": false} {
		if got := rpsSingleCPU([]string{m}); got != want {
			t.Errorf("%s: %v", m, got)
		}
	}
}

func setupIRQ(t *testing.T, after func(w func(string, string))) *Env {
	env := testEnv(t, &fakeRunner{out: map[string]CmdResult{}})
	w := func(name, data string) { writeFile(t, env.ProcRoot, name, data) }
	ws := func(name, data string) { writeFile(t, env.SysRoot, name, data) }
	w("interrupts", interrupts([4]int64{0, 0, 0, 0}, 0))
	w("softirqs", softirqs([4]int64{0, 0, 0, 0}, 0))
	w("stat", procStat([4][3]int64{{0, 0, 0}, {0, 0, 0}, {0, 0, 0}, {0, 0, 0}}))
	w("irq/15/smp_affinity_list", "3\n")
	ws("class/net/eth0/device/vendor", "x")
	ws("class/net/eth0/queues/rx-0/rps_cpus", "0\n")
	ws("class/net/lo/queues/rx-0/rps_cpus", "1\n")
	old := waitFn
	waitFn = func(context.Context, time.Duration) error { after(w); return nil }
	t.Cleanup(func() { waitFn = old })
	return env
}

func TestCPUIRQConcentrated(t *testing.T) {
	env := setupIRQ(t, func(w func(string, string)) {
		w("interrupts", interrupts([4]int64{20, 0, 0, 0}, 5000))
		w("softirqs", softirqs([4]int64{300000, 50000, 50000, 50000}, 500))
		// CPU0: 1 user, 0 idle, 99 softirq; others busy in user.
		w("stat", procStat([4][3]int64{{1, 0, 99}, {98, 0, 2}, {98, 0, 2}, {98, 0, 2}}))
	})
	out, err := cpuIRQ(context.Background(), env, Input{Duration: 5})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"[warn] CPU0 spends 99% of its time in interrupt handling",
		"NET_RX softirqs concentrated on CPU0: 67%",
		"lo steers receive processing to a single CPU with RPS (rps_cpus 1)",
		"eth0 has a single receive queue and RPS is off",
		"No cpufreq interface",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	// eth0 sees 4 IRQs/s: not a cause of the NET_RX load.
	if strings.Contains(out, "eth0 has 1 rx queue and RPS off") {
		t.Errorf("quiet NIC blamed:\n%s", out)
	}
	// Timers and IPIs are per-CPU by nature; never flagged.
	if strings.Contains(out, "IRQ IPI1") || strings.Contains(out, "IRQ 10 (") {
		t.Errorf("per-CPU interrupts flagged:\n%s", out)
	}
	// warn sorted before info.
	if strings.Index(out, "[info]") < strings.Index(out, "[warn]") {
		t.Errorf("info before warn:\n%s", out)
	}
}

func TestCPUIRQBalanced(t *testing.T) {
	env := setupIRQ(t, func(w func(string, string)) {
		w("softirqs", softirqs([4]int64{50000, 50000, 50000, 50000}, 500))
		w("stat", procStat([4][3]int64{{10, 85, 5}, {10, 85, 5}, {10, 85, 5}, {10, 85, 5}}))
	})
	writeFile(t, env.SysRoot, "class/net/lo/queues/rx-0/rps_cpus", "0\n")
	out, err := cpuIRQ(context.Background(), env, Input{Duration: 5})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "[warn]") || strings.Contains(out, "concentrated") {
		t.Errorf("balanced load flagged:\n%s", out)
	}
}

func TestCPUFreqThrottled(t *testing.T) {
	env := testEnv(t, &fakeRunner{out: map[string]CmdResult{}})
	ws := func(name, data string) { writeFile(t, env.SysRoot, name, data) }
	for _, c := range []string{"cpu0", "cpu1"} {
		ws("devices/system/cpu/"+c+"/cpufreq/scaling_cur_freq", "800000\n")
		ws("devices/system/cpu/"+c+"/cpufreq/cpuinfo_max_freq", "3000000\n")
		ws("devices/system/cpu/"+c+"/cpufreq/scaling_max_freq", "1200000\n")
		ws("devices/system/cpu/"+c+"/cpufreq/scaling_governor", "powersave\n")
		ws("devices/system/cpu/"+c+"/cpufreq/scaling_driver", "acpi-cpufreq\n")
		ws("devices/system/cpu/"+c+"/thermal_throttle/core_throttle_count", "12\n")
		ws("devices/system/cpu/"+c+"/thermal_throttle/package_throttle_count", "3\n")
	}
	ws("class/thermal/thermal_zone0/temp", "95000\n")
	ws("class/thermal/thermal_zone0/type", "x86_pkg_temp\n")
	sec, sig := cpuFreq(env, map[int]float64{0: 100, 1: 20})
	all := sec + strings.Join(sig, "\n")
	for _, want := range []string{
		"powersave governor with acpi-cpufreq",
		"scaling_max_freq is capped below the CPU's maximum: CPU0 max 1200 of 3000",
		"busy CPUs run well below their maximum frequency: CPU0 100% busy at 800 of 3000",
		"thermal throttling events since boot: core 24, package 6",
		"x86_pkg_temp at 95°C",
		"CPU0          800       3000       1200 powersave",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	if strings.Contains(all, "CPU1 20% busy") {
		t.Errorf("idle CPU reported as slow:\n%s", all)
	}
}
