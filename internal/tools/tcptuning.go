package tools

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// tcp_tuning: are the TCP buffer and window settings reasonable for this
// host's links and the RTTs its connections actually see? Settings come from
// /proc/sys, link speed from /sys/class/net/*/speed, and live evidence from
// ss -tin (RTT, window scaling, and the kernel's rwnd_limited /
// sndbuf_limited timers).

// pageSize is the kernel page size used to convert tcp_mem; tests override it.
var pageSize = os.Getpagesize

type tuneVal struct {
	vals []int64
	ok   bool
}

func readSysctlVals(procRoot, name string) tuneVal {
	data, err := os.ReadFile(filepath.Join(procRoot, "sys", filepath.FromSlash(name)))
	if err != nil {
		return tuneVal{}
	}
	var v tuneVal
	for _, f := range strings.Fields(string(data)) {
		n, err := strconv.ParseInt(f, 10, 64)
		if err != nil {
			return tuneVal{}
		}
		v.vals = append(v.vals, n)
	}
	v.ok = len(v.vals) > 0
	return v
}

func readSysctlStr(procRoot, name string) string {
	data, err := os.ReadFile(filepath.Join(procRoot, "sys", filepath.FromSlash(name)))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// ssConn is one connection from ss -tin.
type ssConn struct {
	local, peer       string
	rttMs             float64
	wscale            bool
	busyMs            float64
	rwndMs, sndbufMs  float64
	rwndPct, sndbufPc float64
	loopback          bool
	// From skmem and the info line, for the buffer-full check.
	sndbuf, wqueued int64 // skmem tb (send buffer size), w (bytes queued)
	cwnd, mss       int64
	rcvbuf, rqueued int64 // skmem rb (receive buffer size), r (bytes held)
	recvQ           int64 // Recv-Q: bytes not yet read by the application
	proc            string
}

// rcvbufFull reports a receive buffer filled with data the application has
// not read yet. Only part of rb is advertised as window (tcp_adv_win_scale)
// and skb overhead counts too, so a sender can never fill it completely: at
// 75% the advertised window is already close to zero (a small SO_RCVBUF on
// the VM stalled the sender at 81%). Only the receiving host sees this; the
// sender sees it as rwnd_limited.
func (c ssConn) rcvbufFull() bool {
	return c.rcvbuf > 0 && c.recvQ > 0 && c.rqueued*4 >= c.rcvbuf*3
}

// sndbufFull reports a send buffer that is full and smaller than the
// congestion window, i.e. the buffer, not the network, limits sending. The
// kernel's sndbuf_limited timer misses this case (e.g. SO_SNDBUF set by the
// application), so it is checked directly.
func (c ssConn) sndbufFull() bool {
	return c.sndbuf > 0 && c.wqueued*10 >= c.sndbuf*9 && c.cwnd*c.mss > c.sndbuf
}

var (
	ssRTTRe    = regexp.MustCompile(`\brtt:([\d.]+)/`)
	ssBusyRe   = regexp.MustCompile(`\bbusy:(\d+)ms`)
	ssRwndRe   = regexp.MustCompile(`\brwnd_limited:(\d+)ms\(([\d.]+)%\)`)
	ssSndbufRe = regexp.MustCompile(`\bsndbuf_limited:(\d+)ms\(([\d.]+)%\)`)
	ssTbRe     = regexp.MustCompile(`skmem:\(.*?\btb(\d+)`)
	ssWRe      = regexp.MustCompile(`skmem:\(.*?\bw(\d+)`)
	ssCwndRe   = regexp.MustCompile(`\bcwnd:(\d+)`)
	ssMssRe    = regexp.MustCompile(`\bmss:(\d+)`)
	ssRbRe     = regexp.MustCompile(`skmem:\(r(\d+),rb(\d+)`)
)

// parseSSInfo parses ss -tin: a state line followed by an indented info line.
func parseSSInfo(out string) []ssConn {
	var conns []ssConn
	var cur *ssConn
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 5 && !strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, " ") {
			if f[0] != "ESTAB" {
				cur = nil // header or another state
				continue
			}
			conns = append(conns, ssConn{local: f[3], peer: f[4]})
			cur = &conns[len(conns)-1]
			cur.loopback = isLoopbackAddr(cur.peer)
			cur.recvQ, _ = strconv.ParseInt(f[1], 10, 64)
			if m := ssProcRe.FindStringSubmatch(line); m != nil {
				cur.proc = fmt.Sprintf("%s(pid %s)", m[1], m[2])
			}
			continue
		}
		if cur == nil || len(f) == 0 {
			continue
		}
		if m := ssRTTRe.FindStringSubmatch(line); m != nil {
			cur.rttMs, _ = strconv.ParseFloat(m[1], 64)
		}
		cur.wscale = cur.wscale || strings.Contains(line, "wscale:")
		if m := ssBusyRe.FindStringSubmatch(line); m != nil {
			cur.busyMs, _ = strconv.ParseFloat(m[1], 64)
		}
		if m := ssRwndRe.FindStringSubmatch(line); m != nil {
			cur.rwndMs, _ = strconv.ParseFloat(m[1], 64)
			cur.rwndPct, _ = strconv.ParseFloat(m[2], 64)
		}
		if m := ssSndbufRe.FindStringSubmatch(line); m != nil {
			cur.sndbufMs, _ = strconv.ParseFloat(m[1], 64)
			cur.sndbufPc, _ = strconv.ParseFloat(m[2], 64)
		}
		if m := ssRbRe.FindStringSubmatch(line); m != nil {
			cur.rqueued, _ = strconv.ParseInt(m[1], 10, 64)
			cur.rcvbuf, _ = strconv.ParseInt(m[2], 10, 64)
		}
		for re, dst := range map[*regexp.Regexp]*int64{ssTbRe: &cur.sndbuf, ssWRe: &cur.wqueued, ssCwndRe: &cur.cwnd, ssMssRe: &cur.mss} {
			if m := re.FindStringSubmatch(line); m != nil {
				*dst, _ = strconv.ParseInt(m[1], 10, 64)
			}
		}
	}
	return conns
}

func isLoopbackAddr(a string) bool {
	a = strings.TrimPrefix(a, "[")
	return strings.HasPrefix(a, "127.") || strings.HasPrefix(a, "::1") || strings.HasPrefix(a, "::ffff:127.")
}

// effectiveWindow approximates how much of a receive buffer is advertised
// as window: tcp_adv_win_scale reserves part of it for overhead. (Kernels
// 6.5+ measure this ratio per socket; the sysctl is then only the initial
// guess, so treat the result as an estimate.)
func effectiveWindow(buf int64, advWinScale int64, scaling bool) int64 {
	w := buf
	switch {
	case advWinScale > 0:
		w = buf - buf>>advWinScale
	case advWinScale < 0:
		w = buf >> -advWinScale
	}
	if !scaling {
		w = min(w, 65535)
	}
	return w
}

// ceilingMbps is the throughput one connection can reach with window w bytes at rtt.
func ceilingMbps(w int64, rtt time.Duration) float64 {
	return float64(w) * 8 / rtt.Seconds() / 1e6
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func humanMbps(m float64) string {
	if m >= 1000 {
		return fmt.Sprintf("%.1f Gbit/s", m/1000)
	}
	return fmt.Sprintf("%.0f Mbit/s", m)
}

// linkSpeedMbps returns the fastest physical interface and its speed, or 0.
func linkSpeedMbps(sysRoot string) (string, int64) {
	best, bestName := int64(0), ""
	for _, i := range listIfaces(sysRoot) {
		if !i.physical {
			continue
		}
		data, err := os.ReadFile(filepath.Join(sysRoot, "class", "net", i.name, "speed"))
		if err != nil {
			continue
		}
		v, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
		if err == nil && v > best && v < 1_000_000 { // -1 / bogus values mean unknown
			best, bestName = v, i.name
		}
	}
	return bestName, best
}

func percentile(xs []float64, p float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	i := int(math.Ceil(p*float64(len(s)))) - 1
	return s[max(0, min(i, len(s)-1))]
}

func tcpTuning(ctx context.Context, e *Env, _ Input) (string, error) {
	p := e.ProcRoot
	var signals []string
	warn := func(f string, a ...any) { signals = append(signals, "[warn] "+fmt.Sprintf(f, a...)) }
	info := func(f string, a ...any) { signals = append(signals, "[info] "+fmt.Sprintf(f, a...)) }

	ws := readSysctlVals(p, "net/ipv4/tcp_window_scaling")
	rmem := readSysctlVals(p, "net/ipv4/tcp_rmem")
	wmem := readSysctlVals(p, "net/ipv4/tcp_wmem")
	mod := readSysctlVals(p, "net/ipv4/tcp_moderate_rcvbuf")
	adv := readSysctlVals(p, "net/ipv4/tcp_adv_win_scale")
	coreRmax := readSysctlVals(p, "net/core/rmem_max")
	coreWmax := readSysctlVals(p, "net/core/wmem_max")
	coreRdef := readSysctlVals(p, "net/core/rmem_default")
	coreWdef := readSysctlVals(p, "net/core/wmem_default")
	tcpMem := readSysctlVals(p, "net/ipv4/tcp_mem")
	sack := readSysctlVals(p, "net/ipv4/tcp_sack")
	ts := readSysctlVals(p, "net/ipv4/tcp_timestamps")
	ssai := readSysctlVals(p, "net/ipv4/tcp_slow_start_after_idle")
	cc := readSysctlStr(p, "net/ipv4/tcp_congestion_control")

	scaling := !ws.ok || ws.vals[0] != 0
	advScale := int64(1)
	if adv.ok {
		advScale = adv.vals[0]
	}

	// ---- live connections ----
	var conns []ssConn
	ssNote := ""
	res, err := e.Runner.Run(ctx, Command{Names: []string{"ss"}, Args: []string{"-tinmp"}, Timeout: 10 * time.Second})
	switch {
	case err != nil:
		ssNote = "ss unavailable: " + err.Error()
	case res.ExitCode != 0:
		ssNote = "ss failed: " + firstNonEmpty(strings.TrimSpace(res.Stderr), fmt.Sprintf("exit %d", res.ExitCode))
	default:
		conns = parseSSInfo(res.Stdout)
	}
	var rtts []float64
	noWscale := map[string]int{}
	noWscaleN, remoteN := 0, 0
	var noWscaleRTT []float64
	for _, c := range conns {
		if c.loopback {
			continue
		}
		remoteN++
		if c.rttMs > 0 {
			rtts = append(rtts, c.rttMs)
		}
		if !c.wscale {
			noWscaleN++
			if c.rttMs > 0 {
				noWscaleRTT = append(noWscaleRTT, c.rttMs)
			}
			host := c.peer
			if i := strings.LastIndex(host, ":"); i > 0 {
				host = host[:i]
			}
			noWscale[host]++
		}
	}
	p50, p90, pmax := percentile(rtts, 0.5), percentile(rtts, 0.9), percentile(rtts, 1)

	// ---- reference: link speed and RTT ----
	ifName, speed := linkSpeedMbps(e.SysRoot)
	refRTT := 10 * time.Millisecond
	refNote := "no remote connections to measure, assuming 10 ms"
	if len(rtts) > 0 {
		refRTT = time.Duration(max(p90, 0.05) * float64(time.Millisecond))
		refNote = fmt.Sprintf("p90 RTT of %d remote connections", len(rtts))
	}

	// ---- settings checks ----
	if ws.ok && ws.vals[0] == 0 {
		warn("tcp_window_scaling=0: every TCP window is capped at 64 KB, i.e. %s per connection at 10 ms RTT and %s at %s. Set net.ipv4.tcp_window_scaling=1.",
			humanMbps(ceilingMbps(65535, 10*time.Millisecond)), humanMbps(ceilingMbps(65535, refRTT)), refRTT)
	}
	if mod.ok && mod.vals[0] == 0 {
		def := "tcp_rmem default"
		if rmem.ok && len(rmem.vals) == 3 {
			def = humanBytes(rmem.vals[1]) + " (tcp_rmem default)"
		}
		warn("tcp_moderate_rcvbuf=0: receive-buffer autotuning is off, so receive buffers stay at %s and never grow toward tcp_rmem max; long-RTT or fast transfers will be window-limited. Set net.ipv4.tcp_moderate_rcvbuf=1.", def)
	}
	check3 := func(name string, v tuneVal) bool {
		if !v.ok {
			return false
		}
		if len(v.vals) != 3 {
			warn("%s has %d values, expected 3 (min default max).", name, len(v.vals))
			return false
		}
		if v.vals[0] > v.vals[1] || v.vals[1] > v.vals[2] {
			warn("%s = %v is not ordered min <= default <= max; the kernel clamps it, so the effective values differ from what was intended.", name, v.vals)
		}
		return true
	}
	rOK, wOK := check3("tcp_rmem", rmem), check3("tcp_wmem", wmem)

	type ceil struct {
		name string
		win  int64
	}
	var ceilings []ceil
	if rOK {
		ceilings = append(ceilings, ceil{"receive (tcp_rmem max)", effectiveWindow(rmem.vals[2], advScale, scaling)})
	}
	if wOK {
		w := wmem.vals[2]
		if !scaling {
			w = min(w, 65535)
		}
		ceilings = append(ceilings, ceil{"send (tcp_wmem max)", w})
	}
	for _, c := range ceilings {
		if !scaling {
			break // the 64 KB cap is the cause; reported above
		}
		got := ceilingMbps(c.win, refRTT)
		switch {
		case speed > 0 && got < 0.5*float64(speed):
			need := int64(float64(speed) * 1e6 / 8 * refRTT.Seconds())
			warn("%s allows a window of %s: one connection reaches at most %s at %s RTT (%s), below the %s link (%s). The bandwidth-delay product is %s; raise the max to at least %s.",
				c.name, humanBytes(c.win), humanMbps(got), refRTT, refNote, humanMbps(float64(speed)), ifName, humanBytes(need), humanBytes(2*need))
		case c.win < 1<<20:
			info("%s allows only %s of window: %s per connection at 10 ms RTT, %s at 50 ms.", c.name, humanBytes(c.win),
				humanMbps(ceilingMbps(c.win, 10*time.Millisecond)), humanMbps(ceilingMbps(c.win, 50*time.Millisecond)))
		}
	}

	// net.core.*: only explicit SO_RCVBUF/SO_SNDBUF and non-TCP sockets.
	udpRcvbufErr := int64(0)
	if data, err := os.ReadFile(filepath.Join(p, "net", "snmp")); err == nil {
		udpRcvbufErr = parseSNMP(string(data))["Udp.RcvbufErrors"]
	}
	if coreRmax.ok && coreRmax.vals[0] <= 256*1024 && udpRcvbufErr > 0 {
		warn("net.core.rmem_max is %s and UDP has dropped %d datagrams on full receive buffers since boot: applications cannot get a larger SO_RCVBUF than rmem_max (the request is silently capped). Raise net.core.rmem_max (e.g. 16-64 MB) and set SO_RCVBUF in the application.", humanBytes(coreRmax.vals[0]), udpRcvbufErr)
	}
	if rOK && coreRmax.ok && coreRmax.vals[0] < rmem.vals[2] {
		info("net.core.rmem_max (%s) < tcp_rmem max (%s): fine for autotuned TCP, but an application that sets SO_RCVBUF itself is capped at %s and loses autotuning, so it may end up with a smaller window than autotuning would give.",
			humanBytes(coreRmax.vals[0]), humanBytes(rmem.vals[2]), humanBytes(coreRmax.vals[0]))
	}
	if sack.ok && sack.vals[0] == 0 {
		warn("tcp_sack=0: without selective ACKs every loss costs more retransmission and recovery time; set net.ipv4.tcp_sack=1.")
	}
	if ts.ok && ts.vals[0] == 0 {
		warn("tcp_timestamps=0: weaker RTT measurement and no PAWS protection on fast links; set net.ipv4.tcp_timestamps=1 unless there is a specific reason.")
	}

	// tcp_mem vs current usage (pages).
	tcpMemLine := ""
	if tcpMem.ok && len(tcpMem.vals) == 3 {
		page := int64(pageSize())
		used := int64(-1)
		if data, err := os.ReadFile(filepath.Join(p, "net", "sockstat")); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				f := strings.Fields(line)
				if len(f) > 0 && f[0] == "TCP:" {
					for i := 1; i+1 < len(f); i += 2 {
						if f[i] == "mem" {
							used, _ = strconv.ParseInt(f[i+1], 10, 64)
						}
					}
				}
			}
		}
		pressure, hard := tcpMem.vals[1], tcpMem.vals[2]
		tcpMemLine = fmt.Sprintf("tcp_mem (pages)            %v = low %s / pressure %s / max %s", tcpMem.vals,
			humanBytes(tcpMem.vals[0]*page), humanBytes(pressure*page), humanBytes(hard*page))
		if used >= 0 {
			tcpMemLine += fmt.Sprintf("; in use %s", humanBytes(used*page))
			switch {
			case used >= pressure:
				warn("TCP is using %s, above the tcp_mem pressure threshold (%s): the kernel shrinks socket buffers, so throughput drops for all connections; at max (%s) new allocations fail. Raise net.ipv4.tcp_mem or find the sockets holding memory (ss -tm).",
					humanBytes(used*page), humanBytes(pressure*page), humanBytes(hard*page))
			case used >= pressure*8/10:
				info("TCP memory %s is at %.0f%% of the tcp_mem pressure threshold.", humanBytes(used*page), 100*float64(used)/float64(pressure))
			}
		}
	}

	// ---- live evidence ----
	if remoteN > 0 && noWscaleN > 0 && scaling {
		var top []string
		for _, x := range topCounts(noWscale, 3) {
			top = append(top, fmt.Sprintf("%s ×%d", x.k, x.n))
		}
		rtt := refRTT
		if len(noWscaleRTT) > 0 {
			rtt = time.Duration(max(percentile(noWscaleRTT, 0.9), 0.05) * float64(time.Millisecond))
		}
		ceil := ceilingMbps(65535, rtt)
		msg := fmt.Sprintf("%d of %d remote connections have no window scaling (no wscale in ss): the peer or a middlebox (NAT, firewall, load balancer) did not negotiate it, so their windows are capped at 64 KB whatever tcp_rmem says, i.e. %s at their p90 RTT of %.1f ms. Peers: %s.",
			noWscaleN, remoteN, humanMbps(ceil), float64(rtt)/float64(time.Millisecond), strings.Join(top, ", "))
		limiting := (speed > 0 && ceil < 0.5*float64(speed)) || (speed == 0 && ceil < 100)
		if limiting {
			warn("%s This is below the link speed, so these connections are window-limited.", msg)
		} else {
			info("%s Little impact at this RTT, but transfers to distant peers through the same path would be capped.", msg)
		}
	}
	type lim struct {
		c   ssConn
		pct float64
	}
	var rwnd, sndbuf []lim
	for _, c := range conns {
		if c.busyMs < 100 {
			continue // too little sending time to judge
		}
		if c.rwndPct >= 10 {
			rwnd = append(rwnd, lim{c, c.rwndPct})
		}
		if c.sndbufPc >= 10 || c.sndbufFull() {
			sndbuf = append(sndbuf, lim{c, c.sndbufPc})
		}
	}
	describe := func(ls []lim) string {
		sort.Slice(ls, func(i, j int) bool { return ls[i].pct > ls[j].pct })
		var parts []string
		for i, l := range ls {
			if i == 3 {
				parts = append(parts, fmt.Sprintf("+%d more", len(ls)-3))
				break
			}
			if l.pct > 0 {
				parts = append(parts, fmt.Sprintf("%s->%s %.0f%% of %.0fms busy", l.c.local, l.c.peer, l.pct, l.c.busyMs))
			} else { // detected from skmem
				parts = append(parts, fmt.Sprintf("%s->%s send buffer %s full while cwnd x mss = %s", l.c.local, l.c.peer, humanBytes(l.c.sndbuf), humanBytes(l.c.cwnd*l.c.mss)))
			}
		}
		return strings.Join(parts, "; ")
	}
	if len(rwnd) > 0 {
		warn("%d connections spent >=10%% of their sending time limited by the PEER's receive window (rwnd_limited): %s. The receiver's buffer (its tcp_rmem max / SO_RCVBUF, or missing window scaling) or a slow-reading receiving application is the bottleneck, not this host's send side.", len(rwnd), describe(rwnd))
	}
	if len(sndbuf) > 0 {
		warn("%d connections are limited by THIS host's send buffer (sndbuf_limited time >=10%%, or the buffer is full and smaller than the congestion window): %s. A small fixed buffer usually means the application set SO_SNDBUF (capped by net.core.wmem_max, and it disables autotuning); otherwise raise tcp_wmem max.", len(sndbuf), describe(sndbuf))
	}

	rcvFull := receiveSideSignals(conns, rmem, coreRmax, rOK, warn)

	// ---- render ----
	var b strings.Builder
	b.WriteString("# TCP buffer and window tuning\n")
	b.WriteString("\n## Signals\n")
	hasWarn := false
	for _, s := range signals {
		hasWarn = hasWarn || strings.HasPrefix(s, "[warn]")
	}
	if !hasWarn {
		b.WriteString("[ok] buffer and window settings are not limiting the connections seen, for this link speed and RTT.\n")
	}
	for _, s := range signals {
		b.WriteString(s + "\n")
	}

	b.WriteString("\n## Settings\n")
	show := func(name string, v tuneVal, meaning string) {
		val := "unavailable"
		if v.ok {
			parts := make([]string, len(v.vals))
			for i, x := range v.vals {
				parts[i] = strconv.FormatInt(x, 10)
			}
			val = strings.Join(parts, " ")
		}
		fmt.Fprintf(&b, "%-28s %-24s %s\n", name, val, meaning)
	}
	show("tcp_window_scaling", ws, "windows above 64 KB (must be 1)")
	show("tcp_rmem", rmem, "TCP receive buffer min/default/max; max bounds autotuning")
	show("tcp_wmem", wmem, "TCP send buffer min/default/max; max bounds autotuning")
	show("tcp_moderate_rcvbuf", mod, "receive-buffer autotuning (should be 1)")
	show("tcp_adv_win_scale", adv, "share of the receive buffer used as window")
	show("net.core.rmem_max", coreRmax, "cap for setsockopt SO_RCVBUF (not autotuned TCP)")
	show("net.core.wmem_max", coreWmax, "cap for setsockopt SO_SNDBUF (not autotuned TCP)")
	show("net.core.rmem_default", coreRdef, "default receive buffer of non-TCP sockets (UDP)")
	show("net.core.wmem_default", coreWdef, "default send buffer of non-TCP sockets")
	show("tcp_sack", sack, "selective ACK")
	show("tcp_timestamps", ts, "timestamps (RTT, PAWS)")
	show("tcp_slow_start_after_idle", ssai, "1 = cwnd restarts after idle (hurts bursty long-lived connections)")
	fmt.Fprintf(&b, "%-28s %-24s %s\n", "tcp_congestion_control", firstNonEmpty(cc, "unavailable"), "congestion control algorithm")
	if tcpMemLine != "" {
		b.WriteString(tcpMemLine + "\n")
	}

	b.WriteString("\n## Per-connection throughput ceiling (window / RTT)\n")
	if speed > 0 {
		fmt.Fprintf(&b, "link: %s %s; reference RTT %s (%s)\n", ifName, humanMbps(float64(speed)), refRTT, refNote)
	} else {
		fmt.Fprintf(&b, "link speed unknown (virtual NIC or speed not reported); reference RTT %s (%s)\n", refRTT, refNote)
	}
	if !scaling {
		b.WriteString("window scaling is OFF: windows are capped at 64 KB\n")
	}
	fmt.Fprintf(&b, "%-24s %10s %12s %12s %12s %12s\n", "", "WINDOW", "1ms", "10ms", "50ms", "100ms")
	for _, c := range ceilings {
		fmt.Fprintf(&b, "%-24s %10s", c.name, humanBytes(c.win))
		for _, ms := range []int{1, 10, 50, 100} {
			fmt.Fprintf(&b, " %12s", humanMbps(ceilingMbps(c.win, time.Duration(ms)*time.Millisecond)))
		}
		b.WriteString("\n")
	}
	if rOK {
		fmt.Fprintf(&b, "(receive window = tcp_rmem max minus the tcp_adv_win_scale=%d overhead share; approximate on kernels that measure it per socket)\n", advScale)
	}

	b.WriteString("\n## Established connections (ss -tin)\n")
	switch {
	case ssNote != "":
		b.WriteString(ssNote + "\n")
	case len(conns) == 0:
		b.WriteString("(no established connections)\n")
	default:
		fmt.Fprintf(&b, "%d established (%d remote, %d loopback)\n", len(conns), remoteN, len(conns)-remoteN)
		if len(rtts) > 0 {
			fmt.Fprintf(&b, "remote RTT ms: p50 %.2f, p90 %.2f, max %.2f\n", p50, p90, pmax)
		}
		fmt.Fprintf(&b, "remote without window scaling: %d; rwnd_limited >=10%%: %d; send-buffer limited: %d; receive buffer full: %d\n", noWscaleN, len(rwnd), len(sndbuf), rcvFull)
	}
	return b.String(), nil
}

// receiveSideSignals flags connections whose receive buffer is full of unread
// data, grouped by process, and says why the buffer is the size it is.
// Autotuning starts at tcp_rmem default and grows the buffer only as fast as
// the application consumes data; SO_RCVBUF pins it (at twice the requested
// size, capped by 2 x net.core.rmem_max) and disables autotuning.
func receiveSideSignals(conns []ssConn, rmem, coreRmax tuneVal, rOK bool, warn func(string, ...any)) int {
	type grp struct {
		proc                  string
		n, pinned, atMax, mid int
		queued                int64
		examples              []string
	}
	groups := map[string]*grp{}
	total := 0
	for _, c := range conns {
		if !c.rcvbufFull() {
			continue
		}
		total++
		proc := firstNonEmpty(c.proc, "unknown process")
		g := groups[proc]
		if g == nil {
			g = &grp{proc: proc}
			groups[proc] = g
		}
		g.n++
		g.queued += c.recvQ
		kind := ""
		switch {
		case rOK && c.rcvbuf < rmem.vals[1]:
			g.pinned++
			kind = "pinned"
		case rOK && c.rcvbuf*10 >= rmem.vals[2]*9:
			g.atMax++
			kind = "at tcp_rmem max"
		default:
			g.mid++
			kind = "autotuned"
		}
		if len(g.examples) < 2 {
			g.examples = append(g.examples, fmt.Sprintf("%s<-%s Recv-Q %s, rb %s (%s)", c.local, c.peer, humanBytes(c.recvQ), humanBytes(c.rcvbuf), kind))
		}
	}
	list := make([]*grp, 0, len(groups))
	for _, g := range groups {
		list = append(list, g)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].n != list[j].n {
			return list[i].n > list[j].n
		}
		return list[i].proc < list[j].proc
	})
	for i, g := range list {
		if i == 4 {
			warn("%d more processes have connections with a full receive buffer.", len(list)-i)
			break
		}
		var why []string
		if g.pinned > 0 {
			capNote := ""
			if coreRmax.ok {
				capNote = fmt.Sprintf(", capped at 2 x net.core.rmem_max = %s", humanBytes(2*coreRmax.vals[0]))
			}
			why = append(why, fmt.Sprintf("%d with a buffer below tcp_rmem default (%s): the application set SO_RCVBUF, which pins the size and disables autotuning%s; remove it or set it to the bandwidth-delay product", g.pinned, humanBytes(rmem.vals[1]), capNote))
		}
		if g.atMax > 0 {
			why = append(why, fmt.Sprintf("%d already grown to tcp_rmem max (%s): the application reads slower than data arrives, or the max is too small for the bandwidth-delay product", g.atMax, humanBytes(rmem.vals[2])))
		}
		if g.mid > 0 {
			why = append(why, fmt.Sprintf("%d with autotuning still below max: the application is not reading fast enough (autotuning grows the buffer only as the application consumes data)", g.mid))
		}
		warn("%s: %d connections have a full receive buffer (%s unread in Recv-Q): this host is the receiving bottleneck and advertises a small or zero window, so the senders stall (they see rwnd_limited). %s. Examples: %s. Check where its reading threads block (offcpu_profile) or what they spend CPU on (cpu_profile).",
			g.proc, g.n, humanBytes(g.queued), strings.Join(why, "; "), strings.Join(g.examples, "; "))
	}
	return total
}
