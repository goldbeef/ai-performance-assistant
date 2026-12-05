package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Per-second drop timeline for net_drops. Only cheap file reads (/proc,
// /sys) are sampled each second; ethtool, tc and firewall counters are read
// at the start and end only. The timeline shows when drops happened, so they
// can be matched with application logs, and whether they are continuous or
// come in bursts.

// timelineCats are the drop categories sampled each second, in display order.
var timelineCats = []struct{ key, label string }{
	{"nic", "NIC drops/errors"},
	{"backlog", "softnet backlog drops"},
	{"udp", "UDP receive/send buffer drops"},
	{"listen", "TCP listen queue drops"},
	{"tcpmem", "TCP receive-memory drops"},
	{"conntrack", "conntrack drops/insert_failed"},
	{"ipdisc", "IP discards"},
	{"retrans", "TCP retransmits"},
}

// sysfs counters summed into "nic" (aggregates rx_errors/tx_errors and the
// benign rx_nohandler are left out to avoid double counting).
var timelineNIC = []string{
	"rx_dropped", "rx_missed_errors", "rx_fifo_errors", "rx_over_errors", "rx_crc_errors",
	"rx_frame_errors", "rx_length_errors", "tx_dropped", "tx_fifo_errors", "tx_carrier_errors", "tx_aborted_errors",
}

// lightCounters reads the per-second counters, one value per category.
func lightCounters(e *Env, ifaces []ifaceInfo) map[string]int64 {
	c := map[string]int64{}
	for _, i := range ifaces {
		dir := filepath.Join(e.SysRoot, "class", "net", i.name, "statistics")
		for _, k := range timelineNIC {
			if data, err := os.ReadFile(filepath.Join(dir, k)); err == nil {
				v, _ := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
				c["nic"] += v
			}
		}
	}
	if data, err := os.ReadFile(filepath.Join(e.ProcRoot, "net", "softnet_stat")); err == nil {
		for _, r := range parseSoftnet(string(data)) {
			c["backlog"] += r[1]
		}
	}
	snmp := map[string]int64{}
	for _, f := range []string{"snmp", "netstat"} {
		if data, err := os.ReadFile(filepath.Join(e.ProcRoot, "net", f)); err == nil {
			for k, v := range parseSNMP(string(data)) {
				snmp[k] = v
			}
		}
	}
	c["udp"] = snmp["Udp.InErrors"] + snmp["Udp.SndbufErrors"]
	c["listen"] = max(snmp["TcpExt.ListenDrops"], snmp["TcpExt.ListenOverflows"])
	c["tcpmem"] = snmp["TcpExt.TCPBacklogDrop"] + snmp["TcpExt.TCPRcvQDrop"] + snmp["TcpExt.RcvPruned"] + snmp["TcpExt.OfoPruned"] + snmp["TcpExt.TCPZeroWindowDrop"]
	c["ipdisc"] = snmp["Ip.InDiscards"] + snmp["Ip.OutDiscards"]
	c["retrans"] = snmp["Tcp.RetransSegs"]
	c["outsegs"] = snmp["Tcp.OutSegs"]
	if data, err := os.ReadFile(filepath.Join(e.ProcRoot, "net", "stat", "nf_conntrack")); err == nil {
		ct := parseConntrackProcStat(string(data))
		c["conntrack"] = ct["drop"] + ct["early_drop"] + ct["insert_failed"]
	}
	return c
}

type tick struct {
	at time.Time
	d  map[string]int64 // per-category increase during this second
}

// sampleTimeline waits seconds×1s, reading the light counters after each
// second. On cancellation it returns what it has together with the error.
func sampleTimeline(ctx context.Context, e *Env, ifaces []ifaceInfo, seconds int) ([]tick, error) {
	prev := lightCounters(e, ifaces)
	ticks := make([]tick, 0, seconds)
	for i := 0; i < seconds; i++ {
		if err := waitFn(ctx, time.Second); err != nil {
			return ticks, err
		}
		cur := lightCounters(e, ifaces)
		t := tick{at: time.Now(), d: map[string]int64{}}
		// Only the timeline categories: lightCounters also returns helper
		// counters (outsegs, for perfdiag watch) that are not drops.
		for _, c := range timelineCats {
			if dv := cur[c.key] - prev[c.key]; dv > 0 {
				t.d[c.key] = dv
			}
		}
		ticks = append(ticks, t)
		prev = cur
	}
	return ticks, nil
}

// isDrop reports whether a tick saw any drop (retransmits alone do not count).
func (t tick) isDrop() bool {
	for k := range t.d {
		if k != "retrans" {
			return true
		}
	}
	return false
}

func (t tick) String() string {
	var parts []string
	for _, c := range timelineCats {
		if v := t.d[c.key]; v > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", c.key, v))
		}
	}
	return t.at.Format("15:04:05") + "  " + strings.Join(parts, " ")
}

// renderTimeline summarises the ticks and returns the section and signals.
func renderTimeline(ticks []tick) (string, []string) {
	var b strings.Builder
	var signals []string
	n := len(ticks)
	if n == 0 {
		return "", nil
	}
	var dropTicks []tick
	for _, t := range ticks {
		if t.isDrop() {
			dropTicks = append(dropTicks, t)
		}
	}
	fmt.Fprintf(&b, "1-second samples of /proc and /sys drop counters over %d s (driver, qdisc and firewall counters are compared only between start and end).\n", n)

	// Per-category summary.
	fmt.Fprintf(&b, "%-10s %-32s %10s %10s %12s\n", "CATEGORY", "", "SECONDS", "MAX/s", "TOTAL")
	any := false
	for _, c := range timelineCats {
		var secs int
		var peak, total int64
		for _, t := range ticks {
			if v := t.d[c.key]; v > 0 {
				secs++
				total += v
				peak = max(peak, v)
			}
		}
		if secs == 0 {
			continue
		}
		any = true
		fmt.Fprintf(&b, "%-10s %-32s %10s %10d %12d\n", c.key, c.label, fmt.Sprintf("%d/%d", secs, n), peak, total)
	}
	if !any {
		b.WriteString("(no drop counter moved in any second)\n")
		return b.String(), nil
	}

	pattern := ""
	frac := float64(len(dropTicks)) / float64(n)
	switch {
	case len(dropTicks) == 0:
		pattern = "only retransmits, no drops"
	case frac >= 0.8:
		pattern = "continuous"
	case frac <= 0.3:
		pattern = "bursty"
	default:
		pattern = "frequent but not continuous"
	}
	fmt.Fprintf(&b, "Pattern: drops in %d of %d seconds (%s).\n", len(dropTicks), n, pattern)

	// The seconds with the most drops, shown in time order.
	if len(dropTicks) > 0 {
		worst := append([]tick(nil), dropTicks...)
		total := func(t tick) (s int64) {
			for k, v := range t.d {
				if k != "retrans" {
					s += v
				}
			}
			return s
		}
		sort.SliceStable(worst, func(i, j int) bool { return total(worst[i]) > total(worst[j]) })
		if len(worst) > 12 {
			worst = worst[:12]
		}
		sort.SliceStable(worst, func(i, j int) bool { return worst[i].at.Before(worst[j].at) })
		if len(dropTicks) > len(worst) {
			fmt.Fprintf(&b, "Busiest %d seconds (local time):\n", len(worst))
		} else {
			b.WriteString("Seconds with drops (local time):\n")
		}
		for _, t := range worst {
			b.WriteString("  " + t.String() + "\n")
		}
		if pattern == "bursty" && n >= 10 {
			peak := worst[0]
			for _, t := range worst {
				if total(t) > total(peak) {
					peak = t
				}
			}
			signals = append(signals, fmt.Sprintf("[info] drops are bursty: %d of %d seconds had drops, peak at %s. Match these timestamps with application errors/timeouts; a short window could easily have missed them.",
				len(dropTicks), n, peak.String()))
		}
	}
	return b.String(), signals
}

// formatUptime renders seconds as "7h17m" / "3d4h".
func formatUptime(sec float64) string {
	d := time.Duration(sec) * time.Second
	if d >= 48*time.Hour {
		return fmt.Sprintf("%dd%dh", int(d.Hours())/24, int(d.Hours())%24)
	}
	return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
}

func readUptime(procRoot string) float64 {
	data, err := os.ReadFile(filepath.Join(procRoot, "uptime"))
	if err != nil {
		return 0
	}
	f := strings.Fields(string(data))
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	return v
}

// NetDropCounters returns the cumulative per-category drop counters used by
// the net_drops timeline ("nic", "backlog", "udp", "listen", "tcpmem",
// "conntrack", "ipdisc", "retrans", "outsegs"). It is cheap (file reads
// only) and meant to be called every second by perfdiag watch.
func NetDropCounters(e *Env) map[string]int64 {
	return lightCounters(e, listIfaces(e.SysRoot))
}
