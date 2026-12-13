package tools

import (
	"bufio"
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

// net_drops: packet drops and errors along the receive/transmit path, from
// the NIC (sysfs + ethtool -S) through the kernel backlog (softnet_stat) to
// the protocol stack (/proc/net/snmp + /proc/net/netstat, the counters
// netstat -s and nstat print). Two snapshots, dur seconds apart.

const maxEthtoolIfaces = 8

// ifaceName guards the only model-independent string we pass to a command.
var ifaceName = regexp.MustCompile(`^[A-Za-z0-9_.:@][A-Za-z0-9_.:@-]{0,31}$`)

// sysfs counters that mean a packet was lost or damaged.
var devErrCounters = []string{
	"rx_dropped", "rx_missed_errors", "rx_fifo_errors", "rx_over_errors",
	"rx_crc_errors", "rx_frame_errors", "rx_length_errors", "rx_errors", "rx_nohandler",
	"tx_dropped", "tx_errors", "tx_fifo_errors", "tx_carrier_errors", "tx_aborted_errors", "collisions",
}

// ethtool -S counters worth showing (names vary by driver).
var ethtoolInteresting = regexp.MustCompile(`(?i)drop|err|miss|discard|fifo|overrun|over_|crc|fail|timeout|no_?buf|exhaust|starv|stall|alloc`)

// Counter classes, matched against ethtool -S and sysfs names.
var (
	ringOverflowRe = regexp.MustCompile(`(?i)miss|fifo|overrun|over_err|no_?buf|exhaust|starv|alloc_fail|rx_.*drop`)
	physErrRe      = regexp.MustCompile(`(?i)crc|frame|align|symbol|length_err|carrier|jabber|fragment|undersize|oversize`)
)

type ifaceInfo struct {
	name     string
	physical bool // has a backing device (not veth/bridge/tun/lo)
}

type netSnap struct {
	dev     map[string]map[string]int64 // iface -> /sys/class/net/<if>/statistics
	eth     map[string]map[string]int64 // iface -> ethtool -S
	softnet [][3]int64                  // per CPU: processed, dropped, time_squeeze
	snmp    map[string]int64            // "Tcp.RetransSegs", "TcpExt.ListenOverflows", ...
	qdisc   []qdiscStat                 // tc -s qdisc show, in output order
	fw      fwSnap                      // firewall rule and conntrack counters
}

func netDrops(ctx context.Context, e *Env, in Input) (string, error) {
	ifaces := listIfaces(e.SysRoot)
	var ethIfaces []string
	for _, i := range ifaces {
		if i.physical && len(ethIfaces) < maxEthtoolIfaces {
			ethIfaces = append(ethIfaces, i.name)
		}
	}
	ethErr := map[string]string{}
	before := takeNetSnap(ctx, e, ifaces, ethIfaces, ethErr)
	var tcErr string
	before.qdisc, tcErr = readQdiscs(ctx, e)
	fwFail := map[string]string{}
	before.fw = readFirewall(ctx, e, fwFail)
	neighBefore := takeNeighSnap(e.ProcRoot)
	start := time.Now()
	ticks, err := sampleTimeline(ctx, e, ifaces, in.Duration)
	if err != nil {
		return "", err
	}
	timeline, tlSignals := renderTimeline(ticks)
	after := takeNetSnap(ctx, e, ifaces, ethIfaces, ethErr)
	if tcErr == "" {
		after.qdisc, tcErr = readQdiscs(ctx, e)
	}
	after.fw = readFirewall(ctx, e, fwFail)
	neighAfter := takeNeighSnap(e.ProcRoot)
	dur := max(1, float64(in.Duration), time.Since(start).Seconds())

	rings := map[string]string{}
	for _, name := range ethIfaces {
		if _, failed := ethErr[name]; failed {
			continue
		}
		if r := ethtoolRing(ctx, e, name); r != "" {
			rings[name] = r
		}
	}
	ct := conntrackUsage(e.ProcRoot)
	out := renderNetDrops(ifaces, before, after, dur, ethErr, rings, ct, tcErr, fwFail, timeline, tlSignals, readUptime(e.ProcRoot))
	out += neighAnalysis(ctx, e, neighBefore, neighAfter, dur)
	// UDP drops: attribute them to sockets (per-socket drop counters).
	if after.snmp["Udp.InErrors"] > before.snmp["Udp.InErrors"] || after.snmp["Udp.RcvbufErrors"] > before.snmp["Udp.RcvbufErrors"] {
		out += udpSocketDrops(ctx, e)
	}
	return out, nil
}

// udpSocketDrops lists UDP sockets whose drop counter (ss skmem d<N>) is
// non-zero, worst first.
func udpSocketDrops(ctx context.Context, e *Env) string {
	res, err := e.Runner.Run(ctx, Command{Names: []string{"ss"}, Args: []string{"-uanpm"}, Timeout: 5 * time.Second})
	if err != nil || res.ExitCode != 0 {
		return "\n## UDP sockets with drops\n(ss -uanpm unavailable)\n"
	}
	socks := parseSSDrops(res.Stdout)
	var b strings.Builder
	b.WriteString("\n## UDP sockets with drops (ss -uanpm; drops counted since the socket was created)\n")
	if len(socks) == 0 {
		b.WriteString("(no socket reports drops; the dropping socket may already be closed)\n")
		return b.String()
	}
	fmt.Fprintf(&b, "%-24s %10s %10s %12s  %s\n", "LOCAL", "RECV-Q", "RCVBUF", "DROPS", "PROCESS")
	for i, s := range socks {
		if i == 8 {
			fmt.Fprintf(&b, "(%d more)\n", len(socks)-i)
			break
		}
		fmt.Fprintf(&b, "%-24s %10s %10s %12d  %s\n", s.local, s.recvQ, s.rcvbuf, s.drops, s.proc)
	}
	return b.String()
}

type ssDrop struct {
	local, recvQ, rcvbuf, proc string
	drops                      int64
}

var (
	skmemDropRe = regexp.MustCompile(`skmem:\(.*?\bd(\d+)\)`)
	skmemRbRe   = regexp.MustCompile(`\brb(\d+)`)
	ssProcRe    = regexp.MustCompile(`users:\(\("([^"]+)",pid=(\d+)`)
)

// parseSSDrops parses ss -uanpm output: a socket line followed by a
// "skmem:(...)" line (ss may also print both on one line).
func parseSSDrops(out string) []ssDrop {
	var socks []ssDrop
	var cur *ssDrop
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 5 && (f[0] == "UNCONN" || f[0] == "ESTAB") {
			cur = &ssDrop{recvQ: f[1], local: f[3]}
			if m := ssProcRe.FindStringSubmatch(line); m != nil {
				cur.proc = fmt.Sprintf("%s(pid %s)", m[1], m[2])
			}
		}
		if cur == nil {
			continue
		}
		if m := skmemDropRe.FindStringSubmatch(line); m != nil {
			n, _ := strconv.ParseInt(m[1], 10, 64)
			if rb := skmemRbRe.FindStringSubmatch(line); rb != nil {
				cur.rcvbuf = rb[1]
			}
			if n > 0 {
				cur.drops = n
				socks = append(socks, *cur)
			}
			cur = nil
		}
	}
	sort.SliceStable(socks, func(i, j int) bool { return socks[i].drops > socks[j].drops })
	return socks
}

func listIfaces(sysRoot string) []ifaceInfo {
	dir := filepath.Join(sysRoot, "class", "net")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []ifaceInfo
	for _, ent := range ents {
		name := ent.Name()
		if name == "lo" || !ifaceName.MatchString(name) {
			continue
		}
		_, err := os.Stat(filepath.Join(dir, name, "device"))
		out = append(out, ifaceInfo{name: name, physical: err == nil})
	}
	return out
}

func takeNetSnap(ctx context.Context, e *Env, ifaces []ifaceInfo, ethIfaces []string, ethErr map[string]string) netSnap {
	s := netSnap{dev: map[string]map[string]int64{}, eth: map[string]map[string]int64{}, snmp: map[string]int64{}}
	for _, i := range ifaces {
		s.dev[i.name] = readStatsDir(filepath.Join(e.SysRoot, "class", "net", i.name, "statistics"))
	}
	for _, name := range ethIfaces {
		if _, failed := ethErr[name]; failed {
			continue
		}
		res, err := e.Runner.Run(ctx, Command{Names: []string{"ethtool"}, Args: []string{"-S", name}, Timeout: 5 * time.Second})
		switch {
		case err != nil:
			ethErr[name] = err.Error()
		case res.ExitCode != 0:
			ethErr[name] = firstNonEmpty(strings.TrimSpace(res.Stderr), fmt.Sprintf("exit %d", res.ExitCode))
		default:
			s.eth[name] = parseEthtoolStats(res.Stdout)
		}
	}
	if data, err := os.ReadFile(filepath.Join(e.ProcRoot, "net", "softnet_stat")); err == nil {
		s.softnet = parseSoftnet(string(data))
	}
	for _, f := range []string{"snmp", "netstat"} {
		if data, err := os.ReadFile(filepath.Join(e.ProcRoot, "net", f)); err == nil {
			for k, v := range parseSNMP(string(data)) {
				s.snmp[k] = v
			}
		}
	}
	return s
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return strings.SplitN(a, "\n", 2)[0]
	}
	return b
}

func readStatsDir(dir string) map[string]int64 {
	m := map[string]int64{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return m
	}
	for _, ent := range ents {
		data, err := os.ReadFile(filepath.Join(dir, ent.Name()))
		if err != nil {
			continue
		}
		if v, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64); err == nil {
			m[ent.Name()] = v
		}
	}
	return m
}

// parseEthtoolStats parses "     rx_queue_0_drops: 12" lines.
func parseEthtoolStats(s string) map[string]int64 {
	m := map[string]int64{}
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		i := strings.LastIndex(line, ":")
		if i <= 0 {
			continue
		}
		if v, err := strconv.ParseInt(strings.TrimSpace(line[i+1:]), 10, 64); err == nil {
			m[strings.TrimSpace(line[:i])] = v
		}
	}
	return m
}

// parseSoftnet reads /proc/net/softnet_stat: one row per CPU, hex columns;
// 0 = processed, 1 = dropped (backlog full), 2 = time_squeeze.
func parseSoftnet(s string) [][3]int64 {
	var rows [][3]int64
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		var r [3]int64
		for i := range r {
			v, _ := strconv.ParseInt(f[i], 16, 64)
			r[i] = v
		}
		rows = append(rows, r)
	}
	return rows
}

// parseSNMP reads the header/value line pairs of /proc/net/snmp and
// /proc/net/netstat into "Prefix.Name" keys.
func parseSNMP(s string) map[string]int64 {
	m := map[string]int64{}
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := 0; i+1 < len(lines); i += 2 {
		h, v := strings.Fields(lines[i]), strings.Fields(lines[i+1])
		if len(h) == 0 || len(h) != len(v) || h[0] != v[0] {
			continue
		}
		prefix := strings.TrimSuffix(h[0], ":")
		for j := 1; j < len(h); j++ {
			if n, err := strconv.ParseInt(v[j], 10, 64); err == nil {
				m[prefix+"."+h[j]] = n
			}
		}
	}
	return m
}

var ringRe = regexp.MustCompile(`(?m)^RX:\s+(\d+)`)

// ethtoolRing returns "RX ring 256 / max 4096" from ethtool -g, or "".
func ethtoolRing(ctx context.Context, e *Env, name string) string {
	res, err := e.Runner.Run(ctx, Command{Names: []string{"ethtool"}, Args: []string{"-g", name}, Timeout: 5 * time.Second})
	if err != nil || res.ExitCode != 0 {
		return ""
	}
	// First RX: is the pre-set maximum, the second the current setting.
	m := ringRe.FindAllStringSubmatch(res.Stdout, -1)
	if len(m) < 2 {
		return ""
	}
	return fmt.Sprintf("RX ring %s / max %s", m[1][1], m[0][1])
}

type conntrack struct{ count, max int64 }

func conntrackUsage(procRoot string) *conntrack {
	read := func(name string) (int64, bool) {
		data, err := os.ReadFile(filepath.Join(procRoot, "sys", "net", "netfilter", name))
		if err != nil {
			return 0, false
		}
		v, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
		return v, err == nil
	}
	c, ok1 := read("nf_conntrack_count")
	m, ok2 := read("nf_conntrack_max")
	if !ok1 || !ok2 || m <= 0 {
		return nil
	}
	return &conntrack{c, m}
}

// stackCounter is a protocol counter shown in the table, with what it means.
type stackCounter struct{ key, meaning string }

var stackCounters = []stackCounter{
	{"Ip.InDiscards", "IP input discarded (no buffer etc.)"},
	{"Ip.InHdrErrors", "bad IP header"},
	{"Ip.InAddrErrors", "bad destination address"},
	{"Ip.OutDiscards", "IP output discarded"},
	{"Ip.OutNoRoutes", "no route for outgoing packet"},
	{"Ip.ReasmFails", "fragment reassembly failed"},
	{"Udp.InErrors", "UDP datagrams dropped on receive"},
	{"Udp.RcvbufErrors", "UDP socket receive buffer full"},
	{"Udp.SndbufErrors", "UDP socket send buffer full"},
	{"Udp.NoPorts", "UDP to a port nobody listens on"},
	{"Udp.InCsumErrors", "UDP checksum errors"},
	{"Tcp.InErrs", "bad TCP segments"},
	{"Tcp.InCsumErrors", "TCP checksum errors"},
	{"Tcp.AttemptFails", "failed connection attempts"},
	{"Tcp.EstabResets", "established connections reset"},
	{"Tcp.OutRsts", "RSTs sent"},
	{"TcpExt.TCPTimeouts", "retransmission timeouts (RTO)"},
	{"TcpExt.TCPSynRetrans", "SYN retransmits"},
	{"TcpExt.TCPFastRetrans", "fast retransmits"},
	{"TcpExt.TCPLostRetransmit", "retransmits lost again"},
	{"TcpExt.ListenOverflows", "accept queue full"},
	{"TcpExt.ListenDrops", "SYNs dropped at listen sockets"},
	{"TcpExt.TCPReqQFullDrop", "SYN queue full"},
	{"TcpExt.TCPBacklogDrop", "socket backlog full (owner busy)"},
	{"TcpExt.TCPRcvQDrop", "receive queue over rcvbuf"},
	{"TcpExt.PruneCalled", "receive queue pruned (memory)"},
	{"TcpExt.RcvPruned", "packets dropped by pruning"},
	{"TcpExt.OfoPruned", "out-of-order queue pruned"},
	{"TcpExt.TCPOFODrop", "out-of-order segment dropped"},
	{"TcpExt.TCPZeroWindowDrop", "dropped: zero receive window"},
	{"TcpExt.TCPAbortOnMemory", "connections aborted: tcp_mem"},
	{"TcpExt.TCPMemoryPressures", "entered TCP memory pressure"},
	{"TcpExt.TCPAbortOnTimeout", "connections aborted: too many retransmits"},
}

func renderNetDrops(ifaces []ifaceInfo, before, after netSnap, dur float64, ethErr, rings map[string]string, ct *conntrack, tcErr string, fwFail map[string]string, timeline string, tlSignals []string, uptime float64) string {
	var b strings.Builder
	rate := func(a, b map[string]int64, k string) float64 {
		d := b[k] - a[k]
		if d < 0 { // counter reset / wrap
			return 0
		}
		return float64(d) / dur
	}
	snmpRate := func(k string) float64 { return rate(before.snmp, after.snmp, k) }

	var signals []string
	warn := func(f string, a ...any) { signals = append(signals, "[warn] "+fmt.Sprintf(f, a...)) }
	info := func(f string, a ...any) { signals = append(signals, "[info] "+fmt.Sprintf(f, a...)) }
	var bootOnly []string // drop counters non-zero since boot but quiet in the window

	// ---- interfaces ----
	var ib strings.Builder
	type ifRow struct {
		name            string
		phys            bool
		rxp, txp        float64
		rates           map[string]float64
		boot            map[string]int64
		dropRate, boot0 float64
	}
	var rows []ifRow
	omitted := 0
	for _, i := range ifaces {
		a, z := before.dev[i.name], after.dev[i.name]
		r := ifRow{name: i.name, phys: i.physical, rxp: rate(a, z, "rx_packets"), txp: rate(a, z, "tx_packets"), rates: map[string]float64{}, boot: map[string]int64{}}
		for _, k := range devErrCounters {
			if v := rate(a, z, k); v > 0 {
				r.rates[k] = v
				r.dropRate += v
			}
			if z[k] > 0 {
				r.boot[k] = z[k]
				r.boot0 += float64(z[k])
			}
		}
		if !i.physical && r.dropRate == 0 && r.boot0 == 0 {
			omitted++
			continue
		}
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(x, y int) bool {
		if rows[x].dropRate != rows[y].dropRate {
			return rows[x].dropRate > rows[y].dropRate
		}
		return rows[x].phys && !rows[y].phys
	})
	if len(rows) > 12 {
		omitted += len(rows) - 12
		rows = rows[:12]
	}
	fmt.Fprintf(&ib, "%-14s %10s %10s %10s %10s %10s %10s\n", "IFACE", "RX_PKT/s", "TX_PKT/s", "RX_DROP/s", "RX_ERR/s", "TX_DROP/s", "TX_ERR/s")
	for _, r := range rows {
		name := r.name
		if !r.phys {
			name += "*"
		}
		fmt.Fprintf(&ib, "%-14s %10.1f %10.1f %10.1f %10.1f %10.1f %10.1f\n", name, r.rxp, r.txp,
			r.rates["rx_dropped"], r.rates["rx_errors"], r.rates["tx_dropped"], r.rates["tx_errors"])
		if len(r.rates) > 0 {
			fmt.Fprintf(&ib, "  in window/s: %s\n", formatRates(r.rates))
		}
		if len(r.boot) > 0 {
			fmt.Fprintf(&ib, "  since boot:  %s\n", formatKV(r.boot))
		}
		if ring, ok := rings[r.name]; ok {
			fmt.Fprintf(&ib, "  %s\n", ring)
		}

		// Signals per interface.
		var ring, phys []string
		var ringRate, physRate float64
		for k, v := range r.rates {
			switch {
			case k == "rx_missed_errors" || k == "rx_fifo_errors" || k == "rx_over_errors":
				ring, ringRate = append(ring, k), ringRate+v
			case physErrRe.MatchString(k):
				phys, physRate = append(phys, k), physRate+v
			}
		}
		if ringRate > 0 {
			sort.Strings(ring)
			warn("%s: RX ring/FIFO overflow %.1f/s (%s): the NIC had no free descriptors, the host did not drain the ring fast enough. Check the ring size (ethtool -g; raise with ethtool -G when current < max) and whether one CPU is saturated by softirq (mpstat %%soft, IRQ/RSS spread).", r.name, ringRate, strings.Join(ring, ", "))
		}
		if physRate > 0 {
			sort.Strings(phys)
			warn("%s: physical-layer errors %.1f/s (%s): bad cable/optic/port or duplex mismatch; check link (ethtool %s) and the switch port.", r.name, physRate, strings.Join(phys, ", "), r.name)
		}
		if v := r.rates["rx_dropped"]; v > 0 {
			share := 100 * v / max(r.rxp, 1)
			if share >= 1 || v >= 100 {
				warn("%s: rx_dropped %.1f/s (%.2f%% of received): drops after the NIC handed packets to the kernel (some drivers also count ring drops here): backlog full (see softnet below), unknown protocol/VLAN, or rx_nohandler on bond slaves.", r.name, v, share)
			} else {
				info("%s: rx_dropped %.1f/s (%.3f%% of received): low; often benign (unknown protocol/VLAN, multicast/LLDP, bond backup slave).", r.name, v, share)
			}
		}
		if v := r.rates["tx_dropped"] + r.rates["tx_errors"]; v > 0 {
			warn("%s: TX drops/errors %.1f/s: driver or qdisc queue full, or link down/flapping; see tc -s qdisc and the TX ring.", r.name, v)
		}
		if len(r.rates) == 0 && r.boot0 > 0 {
			bootOnly = append(bootOnly, fmt.Sprintf("%s(%s)", r.name, formatKV(r.boot)))
		}
	}
	if omitted > 0 {
		fmt.Fprintf(&ib, "(%d other virtual interfaces without drops/errors omitted; * = virtual)\n", omitted)
	} else if len(rows) > 0 {
		ib.WriteString("(* = virtual interface)\n")
	}
	if len(ifaces) == 0 {
		ib.WriteString("(no interfaces under /sys/class/net)\n")
	}

	// ---- ethtool -S ----
	var eb strings.Builder
	names := make([]string, 0, len(after.eth))
	for n := range after.eth {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		a, z := before.eth[n], after.eth[n]
		type kv struct {
			k    string
			r    float64
			boot int64
		}
		var list []kv
		for k, v := range z {
			if v > 0 && ethtoolInteresting.MatchString(k) {
				list = append(list, kv{k, rate(a, z, k), v})
			}
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].r != list[j].r {
				return list[i].r > list[j].r
			}
			if list[i].boot != list[j].boot {
				return list[i].boot > list[j].boot
			}
			return list[i].k < list[j].k
		})
		fmt.Fprintf(&eb, "%s: %d driver counters", n, len(z))
		if len(list) == 0 {
			eb.WriteString(", none of the drop/error counters is non-zero\n")
			continue
		}
		eb.WriteString("\n")
		shown := min(len(list), 15)
		fmt.Fprintf(&eb, "  %-36s %12s %14s\n", "COUNTER", "RATE/s", "SINCE_BOOT")
		var ringHits []string
		var ringR float64
		for _, x := range list[:shown] {
			fmt.Fprintf(&eb, "  %-36s %12.1f %14d\n", x.k, x.r, x.boot)
		}
		for _, x := range list {
			if x.r > 0 && ringOverflowRe.MatchString(x.k) && !physErrRe.MatchString(x.k) {
				ringHits, ringR = append(ringHits, x.k), ringR+x.r
			}
		}
		if len(list) > shown {
			fmt.Fprintf(&eb, "  (%d more non-zero drop/error counters)\n", len(list)-shown)
		}
		if ringR > 0 {
			if len(ringHits) > 4 {
				ringHits = append(ringHits[:4], "…")
			}
			warn("%s: driver reports RX drops %.1f/s (%s): ring/buffer exhaustion in the NIC or driver; raise the ring (ethtool -G), spread queues/IRQs across CPUs.", n, ringR, strings.Join(ringHits, ", "))
		}
	}
	for _, n := range sortedKeys(ethErr) {
		fmt.Fprintf(&eb, "%s: ethtool -S failed: %s\n", n, ethErr[n])
	}
	if len(names) == 0 && len(ethErr) == 0 {
		eb.WriteString("(no physical interfaces)\n")
	}

	// ---- softnet ----
	var sb strings.Builder
	if len(after.softnet) == 0 {
		sb.WriteString("(/proc/net/softnet_stat unavailable)\n")
	} else {
		var proc, drop, squeeze, bootDrop, bootSqueeze float64
		var hotCPUs []string
		for cpu, z := range after.softnet {
			var a [3]int64
			if cpu < len(before.softnet) {
				a = before.softnet[cpu]
			}
			d := func(i int) float64 { return float64(max(0, z[i]-a[i])) / dur }
			proc, drop, squeeze = proc+d(0), drop+d(1), squeeze+d(2)
			bootDrop, bootSqueeze = bootDrop+float64(z[1]), bootSqueeze+float64(z[2])
			if d(1) > 0 {
				hotCPUs = append(hotCPUs, fmt.Sprintf("cpu%d %.1f/s", cpu, d(1)))
			}
		}
		fmt.Fprintf(&sb, "%-28s %12s %14s\n", "", "RATE/s", "SINCE_BOOT")
		fmt.Fprintf(&sb, "%-28s %12.1f\n", "processed", proc)
		fmt.Fprintf(&sb, "%-28s %12.1f %14.0f\n", "dropped (backlog full)", drop, bootDrop)
		fmt.Fprintf(&sb, "%-28s %12.1f %14.0f\n", "time_squeeze (budget out)", squeeze, bootSqueeze)
		if drop > 0 {
			warn("softnet backlog drops %.1f/s (%s): per-CPU input queue full; raise net.core.netdev_max_backlog and spread receive load (RPS/RSS) if one CPU dominates.", drop, strings.Join(hotCPUs, ", "))
		} else if bootDrop > 0 {
			bootOnly = append(bootOnly, fmt.Sprintf("softnet dropped=%.0f", bootDrop))
		}
		if squeeze >= 100 {
			warn("softnet time_squeeze %.1f/s: NAPI ran out of budget often, packets wait for the next softirq round; consider net.core.netdev_budget / netdev_budget_usecs and check %%soft per CPU.", squeeze)
		} else if squeeze > 0 {
			info("softnet time_squeeze %.1f/s: softirq budget occasionally exhausted; harmless unless drops follow.", squeeze)
		}
	}

	// ---- protocol stack ----
	var pb strings.Builder
	if len(after.snmp) == 0 {
		pb.WriteString("(/proc/net/snmp unavailable)\n")
	} else {
		outSegs, retrans := snmpRate("Tcp.OutSegs"), snmpRate("Tcp.RetransSegs")
		retransPct := 0.0
		if outSegs > 0 {
			retransPct = 100 * retrans / outSegs
		}
		bootPct := 0.0
		if o := after.snmp["Tcp.OutSegs"]; o > 0 {
			bootPct = 100 * float64(after.snmp["Tcp.RetransSegs"]) / float64(o)
		}
		fmt.Fprintf(&pb, "TCP: out %.1f seg/s, retrans %.1f seg/s = %.2f%% (since boot %.2f%%)\n", outSegs, retrans, retransPct, bootPct)
		fmt.Fprintf(&pb, "UDP: in %.1f dgram/s, out %.1f dgram/s\n", snmpRate("Udp.InDatagrams"), snmpRate("Udp.OutDatagrams"))
		fmt.Fprintf(&pb, "%-26s %10s %14s  %s\n", "COUNTER", "RATE/s", "SINCE_BOOT", "MEANING")
		zero := 0
		for _, c := range stackCounters {
			boot, ok := after.snmp[c.key]
			if !ok {
				continue
			}
			if boot == 0 {
				zero++
				continue
			}
			fmt.Fprintf(&pb, "%-26s %10.1f %14d  %s\n", c.key, snmpRate(c.key), boot, c.meaning)
		}
		if zero > 0 {
			fmt.Fprintf(&pb, "(%d more watched counters are zero since boot)\n", zero)
		}

		// TCP retransmission.
		switch {
		case retrans >= 1 && retransPct >= 1:
			kind := "mostly fast retransmits (loss detected by dupACK/SACK)"
			if syn := snmpRate("TcpExt.TCPSynRetrans"); syn >= retrans/2 {
				kind = fmt.Sprintf("mostly SYN retransmits (%.1f/s): connection setup is failing, not data loss on established flows; see the SYN/listen-queue signals", syn)
			} else if to := snmpRate("TcpExt.TCPTimeouts"); to > snmpRate("TcpExt.TCPFastRetrans") {
				kind = fmt.Sprintf("dominated by RTO timeouts (%.1f/s): whole flights lost or peer unresponsive, each costs ≥200 ms", to)
			}
			warn("TCP retransmission rate %.2f%% (%.1f seg/s), %s. Find the connections with tcp_retrans; correlate with interface/ring drops above.", retransPct, retrans, kind)
		case retrans > 0 && retransPct >= 0.1:
			info("TCP retransmission rate %.2f%% (%.1f seg/s): mild loss.", retransPct, retrans)
		case retrans == 0 && bootPct >= 1:
			bootOnly = append(bootOnly, fmt.Sprintf("TCP retrans %.2f%% since boot", bootPct))
		}
		if v := snmpRate("TcpExt.TCPSynRetrans"); v >= 1 {
			warn("SYN retransmits %.1f/s: outgoing connects are not answered (peer down, SYN dropped by firewall/accept queue, conntrack full).", v)
		}

		// Listen / accept queue.
		if v := snmpRate("TcpExt.ListenOverflows") + snmpRate("TcpExt.ListenDrops"); v > 0 {
			warn("listen queue drops %.1f/s (ListenOverflows %.1f/s, ListenDrops %.1f/s): accept queue full, the application accepts too slowly or the backlog is too small. Compare Recv-Q with Send-Q in ss -lnt; raise net.core.somaxconn and the listen() backlog.",
				v, snmpRate("TcpExt.ListenOverflows"), snmpRate("TcpExt.ListenDrops"))
		}
		if v := snmpRate("TcpExt.TCPReqQFullDrop"); v > 0 {
			warn("SYN queue full %.1f/s: raise net.ipv4.tcp_max_syn_backlog or enable tcp_syncookies; check for a SYN flood.", v)
		}

		// Socket memory.
		var mem []string
		var memRate float64
		for _, k := range []string{"TcpExt.TCPBacklogDrop", "TcpExt.TCPRcvQDrop", "TcpExt.RcvPruned", "TcpExt.OfoPruned", "TcpExt.TCPZeroWindowDrop"} {
			if v := snmpRate(k); v > 0 {
				mem, memRate = append(mem, fmt.Sprintf("%s %.1f/s", strings.TrimPrefix(k, "TcpExt."), v)), memRate+v
			}
		}
		if memRate > 0 {
			warn("TCP receive-side drops %.1f/s (%s): the application reads too slowly or socket buffers are too small (tcp_rmem, SO_RCVBUF).", memRate, strings.Join(mem, ", "))
		}
		if v := snmpRate("TcpExt.TCPAbortOnMemory") + snmpRate("TcpExt.TCPMemoryPressures"); v > 0 {
			warn("TCP memory pressure %.1f/s (TCPMemoryPressures/TCPAbortOnMemory): total TCP memory hit net.ipv4.tcp_mem; check sockstat (ss -s) and tcp_mem.", v)
		}

		// UDP.
		if v := snmpRate("Udp.RcvbufErrors"); v > 0 {
			warn("UDP receive buffer overflow %.1f/s (RcvbufErrors): the application does not read fast enough or SO_RCVBUF/net.core.rmem_max is too small; the dropping sockets are listed at the end.", v)
		}
		if v := snmpRate("Udp.SndbufErrors"); v > 0 {
			warn("UDP send buffer full %.1f/s (SndbufErrors): sending faster than the NIC/qdisc drains (qdisc drops are reported here too); raise SO_SNDBUF/wmem or pace the sender.", v)
		}
		if v := snmpRate("Udp.InErrors") - snmpRate("Udp.RcvbufErrors") - snmpRate("Udp.InCsumErrors"); v > 0.5 {
			warn("UDP InErrors %.1f/s not explained by buffer or checksum errors (e.g. socket filter, memory accounting).", v)
		}
		if v := snmpRate("Udp.InCsumErrors") + snmpRate("Tcp.InCsumErrors"); v > 0 {
			warn("checksum errors %.1f/s: corruption on the wire or a NIC offload bug.", v)
		}
		if v := snmpRate("Udp.NoPorts"); v >= 10 {
			info("UDP NoPorts %.1f/s: datagrams to closed ports (stale clients, scans, DNS retries after a restart).", v)
		}

		// IP.
		if v := snmpRate("Ip.InDiscards") + snmpRate("Ip.OutDiscards"); v > 0 {
			info("IP discards %.1f/s (InDiscards/OutDiscards): packets dropped inside IP; OutDiscards also counts qdisc and netfilter drops on output, so check those sections first.", v)
		}
		if v := snmpRate("Ip.OutNoRoutes"); v > 0 {
			info("IP OutNoRoutes %.1f/s: sending to destinations without a route.", v)
		}

		// Quiet in the window but seen before.
		for _, k := range []string{"TcpExt.ListenOverflows", "TcpExt.TCPBacklogDrop", "TcpExt.TCPRcvQDrop", "TcpExt.TCPAbortOnMemory", "Udp.RcvbufErrors", "Udp.SndbufErrors", "TcpExt.TCPReqQFullDrop"} {
			if after.snmp[k] > 0 && snmpRate(k) == 0 {
				bootOnly = append(bootOnly, fmt.Sprintf("%s=%d", k, after.snmp[k]))
			}
		}
	}

	// ---- tc qdisc ----
	qb := renderQdiscs(before.qdisc, after.qdisc, dur, tcErr, warn, info, &bootOnly)
	fb := renderFirewall(before.fw, after.fw, dur, fwFail, warn, info, &bootOnly)

	if ct != nil {
		pct := 100 * float64(ct.count) / float64(ct.max)
		switch {
		case pct >= 90:
			warn("conntrack table %.0f%% full (%d/%d): new flows are dropped when it fills (kernel log \"nf_conntrack: table full\"); raise net.netfilter.nf_conntrack_max or shorten timeouts.", pct, ct.count, ct.max)
		case pct >= 75:
			info("conntrack table %.0f%% full (%d/%d).", pct, ct.count, ct.max)
		}
	}
	if len(bootOnly) > 0 {
		if len(bootOnly) > 8 {
			bootOnly = append(bootOnly[:8], "…")
		}
		up := ""
		if uptime > 0 {
			up = " (host up " + formatUptime(uptime) + ")"
		}
		info("drops seen since boot%s but not in this window: intermittent or historical, at an unknown time; on their own they are not evidence of a current problem. Rerun net_drops with a longer duration (30-120 s) while the problem happens, and compare totals with uptime to judge frequency: %s", up, strings.Join(bootOnly, "; "))
	}
	signals = append(signals, tlSignals...)

	// ---- assemble: signals first so truncation keeps them ----
	fmt.Fprintf(&b, "# Network drops and errors (sampled over %.0fs; rates per second, totals since boot)\n", dur)
	b.WriteString("\n## Signals\n")
	hasWarn := false
	for _, s := range signals {
		if strings.HasPrefix(s, "[warn]") {
			hasWarn = true
		}
	}
	if !hasWarn {
		b.WriteString("[ok] no packet drops or errors at the NIC, kernel backlog or protocol stack during the window.\n")
	}
	for _, s := range signals {
		b.WriteString(s + "\n")
	}
	if timeline != "" {
		b.WriteString("\n## Drop timeline\n")
		b.WriteString(timeline)
	}
	b.WriteString("\n## Interfaces (/sys/class/net/*/statistics)\n")
	b.WriteString(ib.String())
	b.WriteString("\n## NIC driver counters (ethtool -S, drop/error counters only)\n")
	b.WriteString(eb.String())
	b.WriteString("\n## Traffic control qdiscs (tc -s qdisc show; egress queueing, shaping, netem)\n")
	b.WriteString(qb)
	b.WriteString("\n## Kernel receive backlog (/proc/net/softnet_stat)\n")
	b.WriteString(sb.String())
	b.WriteString("\n## Protocol stack (/proc/net/snmp + /proc/net/netstat; same counters as netstat -s / nstat)\n")
	b.WriteString(pb.String())
	b.WriteString("\n## Firewall and conntrack (netfilter drops)\n")
	if ct != nil {
		fmt.Fprintf(&b, "conntrack table: entries %d / max %d (%.1f%%)\n", ct.count, ct.max, 100*float64(ct.count)/float64(ct.max))
	}
	b.WriteString(fb)
	return b.String()
}

func formatRates(m map[string]float64) string {
	parts := make([]string, 0, len(m))
	for _, k := range sortedKeys(m) {
		parts = append(parts, fmt.Sprintf("%s=%.1f", k, m[k]))
	}
	return strings.Join(parts, " ")
}

func formatKV(m map[string]int64) string {
	parts := make([]string, 0, len(m))
	for _, k := range sortedKeys(m) {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(parts, " ")
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ---- tc qdisc ----

type qdiscStat struct {
	kind, handle, dev, parent, params   string
	sent, dropped, overlimits, requeues int64
	backlog                             string // as printed by tc, e.g. "1514b 1p"
	backlogPkts                         int64
}

func (q qdiscStat) key() string { return q.dev + " " + q.handle + " " + q.parent }

var (
	qdiscSentRe    = regexp.MustCompile(`Sent (\d+) bytes (\d+) pkt \(dropped (\d+), overlimits (\d+) requeues (\d+)\)`)
	qdiscBacklogRe = regexp.MustCompile(`backlog (\S+) (\d+)p`)
	refcntRe       = regexp.MustCompile(`\brefcnt \d+\s*`)
)

// Qdisc families, for interpreting drops.
var (
	qdiscAQM     = map[string]bool{"fq_codel": true, "codel": true, "fq": true, "cake": true, "pie": true, "fq_pie": true, "red": true, "choke": true, "sfq": true, "sfb": true}
	qdiscShaper  = map[string]bool{"tbf": true, "htb": true, "hfsc": true, "cbq": true, "cbs": true, "taprio": true, "etf": true}
	qdiscFIFO    = map[string]bool{"pfifo_fast": true, "pfifo": true, "bfifo": true, "pfifo_head_drop": true}
	qdiscAggregs = map[string]bool{"mq": true, "mqprio": true, "multiq": true} // stats are the sum of their children
)

func readQdiscs(ctx context.Context, e *Env) ([]qdiscStat, string) {
	res, err := e.Runner.Run(ctx, Command{Names: []string{"tc"}, Args: []string{"-s", "qdisc", "show"}, Timeout: 5 * time.Second})
	if err != nil {
		return nil, err.Error()
	}
	if res.ExitCode != 0 {
		return nil, firstNonEmpty(strings.TrimSpace(res.Stderr), fmt.Sprintf("exit %d", res.ExitCode))
	}
	return parseQdiscs(res.Stdout), ""
}

// parseQdiscs parses tc -s qdisc show:
//
//	qdisc netem 8001: dev lo root refcnt 2 limit 1000 delay 20ms loss 5%
//	 Sent 1234 bytes 20 pkt (dropped 1, overlimits 0 requeues 0)
//	 backlog 0b 0p requeues 0
func parseQdiscs(out string) []qdiscStat {
	var qs []qdiscStat
	var cur *qdiscStat
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "qdisc ") {
			f := strings.Fields(line)
			if len(f) < 5 || f[3] != "dev" {
				cur = nil
				continue
			}
			q := qdiscStat{kind: f[1], handle: f[2], dev: f[4]}
			rest := f[5:]
			switch {
			case len(rest) > 0 && rest[0] == "root":
				q.parent, rest = "root", rest[1:]
			case len(rest) > 1 && rest[0] == "parent":
				q.parent, rest = rest[1], rest[2:]
			}
			q.params = strings.TrimSpace(refcntRe.ReplaceAllString(strings.Join(rest, " "), ""))
			qs = append(qs, q)
			cur = &qs[len(qs)-1]
			continue
		}
		if cur == nil {
			continue
		}
		if m := qdiscSentRe.FindStringSubmatch(line); m != nil {
			n := func(i int) int64 { v, _ := strconv.ParseInt(m[i], 10, 64); return v }
			cur.sent, cur.dropped, cur.overlimits, cur.requeues = n(2), n(3), n(4), n(5)
		} else if m := qdiscBacklogRe.FindStringSubmatch(line); m != nil && cur.backlog == "" {
			cur.backlog = m[1] + " " + m[2] + "p"
			cur.backlogPkts, _ = strconv.ParseInt(m[2], 10, 64)
		}
	}
	return qs
}

func shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// renderQdiscs returns the qdisc table and emits signals.
func renderQdiscs(before, after []qdiscStat, dur float64, tcErr string, warn, info func(string, ...any), bootOnly *[]string) string {
	var b strings.Builder
	if tcErr != "" {
		fmt.Fprintf(&b, "(tc unavailable: %s; install iproute2 to see qdisc drops)\n", tcErr)
		return b.String()
	}
	prev := map[string]qdiscStat{}
	for _, q := range before {
		prev[q.key()] = q
	}
	type row struct {
		q                    qdiscStat
		drop, over, req, pps float64
	}
	d := func(a, z int64) float64 { return float64(max(0, z-a)) / dur }
	var rows []row
	noqueue := 0
	for _, q := range after {
		if q.kind == "noqueue" {
			noqueue++
			continue
		}
		p, seen := prev[q.key()]
		if !seen {
			p = q // appeared during the window: no rate
		}
		rows = append(rows, row{q, d(p.dropped, q.dropped), d(p.overlimits, q.overlimits), d(p.requeues, q.requeues), d(p.sent, q.sent)})
	}

	for _, r := range rows {
		q := r.q
		where := fmt.Sprintf("%s qdisc %s (%s)", q.dev, q.kind, q.handle)
		switch {
		case q.kind == "netem":
			warn("%s: netem is injecting network impairment (%s), dropping %.1f pkt/s. netem is a test tool; on a production host it is almost certainly a leftover — remove with tc qdisc del dev %s %s.",
				where, firstNonEmpty(q.params, "no parameters"), r.drop, q.dev, map[bool]string{true: "root", false: "parent " + q.parent}[q.parent == "root"])
		case qdiscAggregs[q.kind]:
			// Children carry the signal.
		case r.drop > 0 && qdiscShaper[q.kind]:
			warn("%s: shaping drops %.1f pkt/s (overlimits %.1f/s): traffic exceeds the configured rate (%s).", where, r.drop, r.over, shorten(q.params, 100))
		case r.drop > 0 && qdiscAQM[q.kind]:
			warn("%s: AQM drops %.1f pkt/s, backlog %s: the egress queue is building up, i.e. the link or an upstream rate limit is saturated (check net_dev %%ifutil); drops here make TCP back off.", where, r.drop, q.backlog)
		case r.drop > 0 && qdiscFIFO[q.kind]:
			warn("%s: queue full, tail drops %.1f pkt/s, backlog %s: sending faster than the device drains; check link speed/utilisation, raise txqueuelen only if bursts are short.", where, r.drop, q.backlog)
		case r.drop > 0:
			warn("%s: drops %.1f pkt/s (overlimits %.1f/s, backlog %s).", where, r.drop, r.over, q.backlog)
		case r.over > 0 && qdiscShaper[q.kind]:
			info("%s: rate limit reached (overlimits %.1f/s, no drops): packets are delayed by shaping (%s).", where, r.over, shorten(q.params, 100))
		case q.backlogPkts >= 100:
			info("%s: standing queue of %s: adds queueing delay on egress.", where, q.backlog)
		}
		if r.drop == 0 && q.dropped > 0 && !qdiscAggregs[q.kind] && q.kind != "netem" {
			*bootOnly = append(*bootOnly, fmt.Sprintf("qdisc %s/%s dropped=%d", q.dev, q.kind, q.dropped))
		}
	}

	if len(rows) == 0 {
		if noqueue > 0 {
			fmt.Fprintf(&b, "(only noqueue qdiscs: %d interfaces without a queue, nothing to drop)\n", noqueue)
		} else {
			b.WriteString("(tc reported no qdiscs)\n")
		}
		return b.String()
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].drop != rows[j].drop {
			return rows[i].drop > rows[j].drop
		}
		return rows[i].q.dropped > rows[j].q.dropped
	})
	fmt.Fprintf(&b, "%-12s %-12s %-10s %10s %11s %10s %10s %10s %12s\n", "DEV", "QDISC", "PARENT", "SENT_PKT/s", "DROP/s", "OVERLIM/s", "REQUEUE/s", "BACKLOG", "DROPPED_BOOT")
	shown := 0
	for _, r := range rows {
		if shown == 15 {
			fmt.Fprintf(&b, "(%d more qdiscs)\n", len(rows)-shown)
			break
		}
		shown++
		q := r.q
		fmt.Fprintf(&b, "%-12s %-12s %-10s %10.1f %11.1f %10.1f %10.1f %10s %12d\n", q.dev, q.kind+" "+q.handle, q.parent, r.pps, r.drop, r.over, r.req, q.backlog, q.dropped)
		if !qdiscFIFO[q.kind] && !qdiscAggregs[q.kind] && q.params != "" && q.kind != "ingress" && q.kind != "clsact" {
			fmt.Fprintf(&b, "  %s\n", shorten(q.params, 140))
		}
	}
	if noqueue > 0 {
		fmt.Fprintf(&b, "(%d noqueue qdiscs omitted)\n", noqueue)
	}
	return b.String()
}
