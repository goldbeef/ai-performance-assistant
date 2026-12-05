package tools

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// tcp_conn: per-peer TCP health from two `ss -tinop` samples. It answers
// "which peer is slow or lossy": RTT now vs the connection's minimum RTT
// (queueing vs distance), jitter, retransmissions during the window,
// spurious retransmits (DSACK, i.e. reordering), and connections stuck in
// RTO backoff.

type tcpConnInfo struct {
	local, peer, users  string
	pids                []int
	srtt, rttvar, minrt float64 // ms
	rto                 float64 // ms
	cwnd, ssthresh      int64
	retransTotal        int64 // retrans:cur/TOTAL (segments)
	retransCur          int64
	lost, backoff       int64
	dataSegsOut         int64
	bytesSent, bytesRtx int64
	dsack               int64
	lastAckMs           int64
	timer               string
	hasLastAck          bool
}

var (
	ssKVRe       = regexp.MustCompile(`\b([a-z_]+):([0-9./]+)`)
	ssTimerRe    = regexp.MustCompile(`timer:\(([^,)]+)[^)]*\)`)
	ssPidRe      = regexp.MustCompile(`pid=(\d+)`)
	ssUsersRe    = regexp.MustCompile(`users:\(\("([^"]+)",pid=(\d+)`)
	listenPortRe = regexp.MustCompile(`:(\d+)$`)
)

// parseSSConnInfo parses `ss -tinop` output (ESTAB connections only).
func parseSSConnInfo(out string) []tcpConnInfo {
	var conns []tcpConnInfo
	var cur *tcpConnInfo
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 5 && !strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, " ") {
			if f[0] != "ESTAB" {
				cur = nil
				continue
			}
			conns = append(conns, tcpConnInfo{local: f[3], peer: f[4]})
			cur = &conns[len(conns)-1]
			if m := ssUsersRe.FindStringSubmatch(line); m != nil {
				cur.users = fmt.Sprintf("%s(pid %s)", m[1], m[2])
			}
			for _, m := range ssPidRe.FindAllStringSubmatch(line, -1) {
				p, _ := strconv.Atoi(m[1])
				cur.pids = append(cur.pids, p)
			}
			if m := ssTimerRe.FindStringSubmatch(line); m != nil {
				cur.timer = m[1]
			}
			continue
		}
		if cur == nil || len(f) == 0 {
			continue
		}
		for _, m := range ssKVRe.FindAllStringSubmatch(line, -1) {
			k, v := m[1], m[2]
			num := func() float64 { x, _ := strconv.ParseFloat(v, 64); return x }
			i64 := func() int64 { x, _ := strconv.ParseInt(v, 10, 64); return x }
			switch k {
			case "rtt":
				a, b, _ := strings.Cut(v, "/")
				cur.srtt, _ = strconv.ParseFloat(a, 64)
				cur.rttvar, _ = strconv.ParseFloat(b, 64)
			case "minrtt":
				cur.minrt = num()
			case "rto":
				cur.rto = num()
			case "cwnd":
				cur.cwnd = i64()
			case "ssthresh":
				cur.ssthresh = i64()
			case "retrans":
				a, b, _ := strings.Cut(v, "/")
				cur.retransCur, _ = strconv.ParseInt(a, 10, 64)
				cur.retransTotal, _ = strconv.ParseInt(b, 10, 64)
			case "lost":
				cur.lost = i64()
			case "backoff":
				cur.backoff = i64()
			case "data_segs_out":
				cur.dataSegsOut = i64()
			case "bytes_sent":
				cur.bytesSent = i64()
			case "bytes_retrans":
				cur.bytesRtx = i64()
			case "dsack_dups":
				cur.dsack = i64()
			case "lastack":
				cur.lastAckMs, cur.hasLastAck = i64(), true
			}
		}
	}
	return conns
}

// parseListenPorts returns local ports in LISTEN state from `ss -tlnH`.
func parseListenPorts(out string) map[string]bool {
	ports := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 4 && f[0] == "LISTEN" {
			if m := listenPortRe.FindStringSubmatch(f[3]); m != nil {
				ports[m[1]] = true
			}
		}
	}
	return ports
}

func splitHostPort(a string) (string, string) {
	i := strings.LastIndex(a, ":")
	if i < 0 {
		return a, ""
	}
	h := strings.TrimSuffix(strings.TrimPrefix(a[:i], "["), "]")
	if j := strings.Index(h, "%"); j >= 0 {
		h = h[:j]
	}
	return strings.TrimPrefix(h, "::ffff:"), a[i+1:]
}

// connDelta is one connection's activity during the window.
type connDelta struct {
	c                    tcpConnInfo
	segs, retrans, dsack int64
	active, inRTO, isNew bool
}

type peerGroup struct {
	peer, port, dir string
	conns           []connDelta
}

func (g *peerGroup) key() string {
	if g.dir == "in" {
		return g.peer + " -> :" + g.port
	}
	return g.peer + ":" + g.port
}

func tcpConn(ctx context.Context, e *Env, in Input) (string, error) {
	ssCmd := Command{Names: []string{"ss"}, Args: []string{"-tinop"}, Timeout: 20 * time.Second}
	first, err := e.Runner.Run(ctx, ssCmd)
	if err != nil {
		return "", err
	}
	if _, err := checkExit(first); err != nil {
		return compactCmdLine(formatCmd(first)), err
	}
	if err := waitFn(ctx, time.Duration(in.Duration)*time.Second); err != nil {
		return "", err
	}
	second, err := e.Runner.Run(ctx, ssCmd)
	if err != nil {
		return "", err
	}
	if _, err := checkExit(second); err != nil {
		return compactCmdLine(formatCmd(second)), err
	}
	listen := map[string]bool{}
	if lr, err := e.Runner.Run(ctx, Command{Names: []string{"ss"}, Args: []string{"-tlnH"}, Timeout: 10 * time.Second}); err == nil && lr.ExitCode == 0 {
		listen = parseListenPorts(lr.Stdout)
	}
	return renderTCPConn(parseSSConnInfo(first.Stdout), parseSSConnInfo(second.Stdout), listen, in), nil
}

func renderTCPConn(before, after []tcpConnInfo, listen map[string]bool, in Input) string {
	topN := in.TopN
	if topN <= 0 {
		topN = 15
	}
	prev := map[string]tcpConnInfo{}
	for _, c := range before {
		prev[c.local+" "+c.peer] = c
	}
	// A loopback connection appears twice (client and server side); keep
	// the client side only, unless the pid filter selects the server.
	locals := map[string]bool{}
	for _, c := range after {
		locals[c.local] = true
	}
	hiddenLoop := 0
	groups := map[string]*peerGroup{}
	var order []*peerGroup
	var all []connDelta
	for _, c := range after {
		if in.PID > 0 && !containsInt(c.pids, in.PID) {
			continue
		}
		if _, lp := splitHostPort(c.local); listen[lp] && locals[c.peer] && in.PID == 0 {
			hiddenLoop++
			continue
		}
		d := connDelta{c: c}
		if p, ok := prev[c.local+" "+c.peer]; ok {
			d.segs = max(0, c.dataSegsOut-p.dataSegsOut)
			d.retrans = max(0, c.retransTotal-p.retransTotal)
			d.dsack = max(0, c.dsack-p.dsack)
		} else {
			d.isNew = true
			d.segs, d.retrans, d.dsack = c.dataSegsOut, c.retransTotal, c.dsack
		}
		d.active = d.segs > 0 || (c.hasLastAck && c.lastAckMs <= int64(max(in.Duration, 1))*1000+1000)
		d.inRTO = c.backoff > 0 || (c.timer == "on" && c.retransCur > 0)
		all = append(all, d)

		_, lp := splitHostPort(c.local)
		ph, pp := splitHostPort(c.peer)
		g := &peerGroup{peer: ph, port: pp, dir: "out"}
		if listen[lp] {
			g.port, g.dir = lp, "in"
		}
		if eg, ok := groups[g.key()]; ok {
			g = eg
		} else {
			groups[g.key()] = g
			order = append(order, g)
		}
		g.conns = append(g.conns, d)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Sampled `ss -tinop` twice, %ds apart", in.Duration)
	if in.PID > 0 {
		fmt.Fprintf(&b, " (only connections of pid %d)", in.PID)
	}
	nActive := 0
	for _, d := range all {
		if d.active {
			nActive++
		}
	}
	fmt.Fprintf(&b, ": %d established connections, %d active during the window, %d peer groups.\n", len(all), nActive, len(order))
	if hiddenLoop > 0 {
		fmt.Fprintf(&b, "%d server-side ends of connections between two local sockets are not listed separately (their client side is).\n", hiddenLoop)
	}
	b.WriteString("RTT figures use active connections only (an idle connection's srtt is stale). minrtt is the lowest RTT the connection has seen, i.e. the path's base latency; srtt well above it means queueing.\n\n")

	type gstat struct {
		g                                *peerGroup
		conns, active, rto, lostNow      int
		p50, p90, maxRTT, minRTT, varP50 float64
		segs, retrans, dsack             int64
		lifeSent, lifeRtx                int64
		proc                             string
		loop                             bool
	}
	var stats []gstat
	for _, g := range order {
		s := gstat{g: g, conns: len(g.conns), loop: isLoopbackAddr(g.peer)}
		var rtts, vars []float64
		s.minRTT = -1
		procs := map[string]int64{}
		for _, d := range g.conns {
			s.segs += d.segs
			s.retrans += d.retrans
			s.dsack += d.dsack
			s.lifeSent += d.c.bytesSent
			s.lifeRtx += d.c.bytesRtx
			if d.inRTO {
				s.rto++
			}
			if d.c.lost > 0 {
				s.lostNow++
			}
			if d.c.users != "" {
				procs[d.c.users]++
			}
			if !d.active || d.c.srtt <= 0 {
				continue
			}
			s.active++
			rtts = append(rtts, d.c.srtt)
			vars = append(vars, d.c.rttvar)
			if d.c.minrt > 0 && (s.minRTT < 0 || d.c.minrt < s.minRTT) {
				s.minRTT = d.c.minrt
			}
		}
		if len(rtts) > 0 {
			s.p50, s.p90, s.maxRTT = percentile(rtts, 0.5), percentile(rtts, 0.9), percentile(rtts, 1)
			s.varP50 = percentile(vars, 0.5)
		}
		if top := topCountsStr(procs, 1); len(top) > 0 {
			s.proc = top[0].k
		}
		stats = append(stats, s)
	}
	retrPct := func(s gstat) float64 {
		if s.segs == 0 {
			return 0
		}
		return 100 * float64(s.retrans) / float64(s.segs)
	}
	sort.SliceStable(stats, func(i, j int) bool {
		a, c := stats[i], stats[j]
		if (a.retrans > 0) != (c.retrans > 0) {
			return a.retrans > 0
		}
		if a.rto != c.rto {
			return a.rto > c.rto
		}
		if a.retrans != c.retrans {
			return a.retrans > c.retrans
		}
		return a.p50 > c.p50
	})

	// Signals.
	var sig []string
	add := func(level, f string, a ...any) { sig = append(sig, "["+level+"] "+fmt.Sprintf(f, a...)) }
	for _, s := range stats {
		k := s.g.key()
		who := ""
		if s.proc != "" {
			who = ", " + s.proc
		}
		pct := retrPct(s)
		spurious := ""
		if s.retrans >= 5 && s.dsack*10 >= s.retrans*3 {
			spurious = fmt.Sprintf(" %d of them were spurious (DSACK: the original arrived), pointing to reordering rather than loss.", s.dsack)
		}
		switch {
		case s.segs >= 100 && pct >= 1:
			add("warn", "%s: %.1f%% of data segments retransmitted during the window (%d/%d, %d conns%s).%s Loss on this path or at the peer; each loss halves cwnd and RTOs add >=200 ms.", k, pct, s.retrans, s.segs, s.conns, who, spurious)
		case s.segs >= 100 && pct >= 0.2:
			add("info", "%s: %.2f%% retransmitted during the window (%d/%d%s).%s", k, pct, s.retrans, s.segs, who, spurious)
		case s.retrans >= 5:
			add("info", "%s: %d retransmits on little traffic (%d segments%s).%s", k, s.retrans, s.segs, who, spurious)
		}
		if s.rto > 0 {
			add("warn", "%s: %d connection(s) in retransmission timeout right now (RTO backoff / retransmit timer running): the peer is not acknowledging. Peer down, packets black-holed (firewall, MTU), or the path is lossy.", k, s.rto)
		}
		if s.active == 0 {
			continue
		}
		queue := s.p50 - s.minRTT
		switch {
		case s.loop && s.p50 >= 1:
			why := "a qdisc on lo, or the receiver/sender starved of CPU"
			if s.minRTT >= 0 && s.p50 >= 2*s.minRTT+1 {
				why = "srtt far above minrtt means packets wait in a queue: a shaping qdisc on lo (tbf/htb) or CPU starvation, not a fixed delay"
			} else if s.minRTT >= 0 {
				why = "srtt close to minrtt means every packet gets the same added delay: typically netem delay on lo"
			}
			add("warn", "%s: loopback RTT %s ms (p50; minrtt %s ms). Loopback should be well under 0.1 ms; %s.", k, fmtMs(s.p50), fmtMs(s.minRTT), why)
		case s.minRTT > 0 && s.p50 >= 2*s.minRTT && queue >= 10:
			add("info", "%s: RTT inflated, p50 srtt %.1f ms vs base (minrtt) %.1f ms: +%.1f ms of queueing in the network (congestion/bufferbloat) or a peer slow to ACK. For small request/response traffic, delayed ACKs (up to ~40 ms) can also inflate srtt; trust it more when retransmits or bulk transfers come with it.", k, s.p50, s.minRTT, queue)
		case s.p50 >= 50 && s.minRTT > 0 && s.p50 < 1.5*s.minRTT:
			add("info", "%s: high but stable RTT %.1f ms (minrtt %.1f ms): path propagation delay (distance), not queueing. Throughput per connection is bounded by window/RTT; see tcp_tuning.", k, s.p50, s.minRTT)
		}
		if s.p50 >= 5 && s.varP50 >= s.p50/2 && !s.loop {
			add("info", "%s: RTT jitter high (rttvar %.1f ms vs srtt %.1f ms).", k, s.varP50, s.p50)
		}
	}

	sort.SliceStable(sig, func(i, j int) bool {
		return strings.HasPrefix(sig[i], "[warn]") && !strings.HasPrefix(sig[j], "[warn]")
	})
	b.WriteString("## Signals\n")
	if len(all) == 0 {
		b.WriteString("[info] no established TCP connections")
		if in.PID > 0 {
			fmt.Fprintf(&b, " for pid %d", in.PID)
		}
		b.WriteString(".\n")
		return b.String()
	}
	if len(sig) == 0 {
		b.WriteString("[ok] no peer with retransmissions, RTO backoff, or inflated RTT during the window.\n")
	}
	for i, s := range sig {
		if i >= 2*topN {
			fmt.Fprintf(&b, "(%d more signals)\n", len(sig)-i)
			break
		}
		b.WriteString(s + "\n")
	}

	b.WriteString("\n## Per peer\n")
	b.WriteString("PEER is \"addr:port\" for outbound connections and \"addr -> :port\" for inbound ones (port = local listening port). RETR% = retransmitted / data segments sent during the window; LIFE% = bytes retransmitted / sent over the connections' lifetime.\n")
	fmt.Fprintf(&b, "%-34s %5s %6s %22s %8s %7s %8s %8s %6s %6s %4s  %s\n", "PEER", "CONNS", "ACTIVE", "SRTT_MS p50/p90/max", "MINRTT", "RTTVAR", "SEGS_OUT", "RETRANS", "RETR%", "LIFE%", "RTO", "PROCESS")
	for i, s := range stats {
		if i >= topN {
			fmt.Fprintf(&b, "(%d more peers)\n", len(stats)-topN)
			break
		}
		rtt, minr, rv := "-", "-", "-"
		if s.active > 0 {
			rtt = fmt.Sprintf("%s/%s/%s", fmtMs(s.p50), fmtMs(s.p90), fmtMs(s.maxRTT))
			rv = fmtMs(s.varP50)
			if s.minRTT >= 0 {
				minr = fmtMs(s.minRTT)
			}
		}
		life := "-"
		if s.lifeSent > 0 {
			life = fmt.Sprintf("%.2f", 100*float64(s.lifeRtx)/float64(s.lifeSent))
		}
		rp := "-"
		if s.segs > 0 {
			rp = fmt.Sprintf("%.2f", retrPct(s))
		}
		fmt.Fprintf(&b, "%-34s %5d %6d %22s %8s %7s %8d %8d %6s %6s %4d  %s\n", s.g.key(), s.conns, s.active, rtt, minr, rv, s.segs, s.retrans, rp, life, s.rto, s.proc)
	}

	// Individual connections worth a look.
	var bad []connDelta
	for _, d := range all {
		if d.retrans > 0 || d.inRTO || d.c.lost > 0 {
			bad = append(bad, d)
		}
	}
	if len(bad) > 0 {
		sort.SliceStable(bad, func(i, j int) bool {
			if bad[i].inRTO != bad[j].inRTO {
				return bad[i].inRTO
			}
			return bad[i].retrans > bad[j].retrans
		})
		b.WriteString("\n## Connections with retransmits or timeouts\n")
		fmt.Fprintf(&b, "%-24s %-24s %8s %8s %6s %5s %8s %10s %5s %7s %8s  %s\n", "LOCAL", "PEER", "SRTT", "MINRTT", "RTO", "CWND", "SSTHRESH", "RETR_WIN", "LOST", "BACKOFF", "TIMER", "PROCESS")
		for i, d := range bad {
			if i >= topN {
				fmt.Fprintf(&b, "(%d more)\n", len(bad)-topN)
				break
			}
			ss := "-"
			if d.c.ssthresh > 0 {
				ss = strconv.FormatInt(d.c.ssthresh, 10)
			}
			win := fmt.Sprintf("%d/%d", d.retrans, d.segs)
			if d.isNew {
				win += "*"
			}
			timer := d.c.timer
			if timer == "" {
				timer = "-"
			}
			fmt.Fprintf(&b, "%-24s %-24s %8s %8s %6s %5d %8s %10s %5d %7d %8s  %s\n", d.c.local, d.c.peer, fmtMs(d.c.srtt), fmtMs(d.c.minrt), fmtMs(d.c.rto), d.c.cwnd, ss, win, d.c.lost, d.c.backoff, timer, d.c.users)
		}
		b.WriteString("RETR_WIN = retransmitted/data segments during the window (* = connection opened during the window, counts since open). ssthresh is set after a loss; cwnd far below the bandwidth-delay product means loss is limiting throughput.\n")
	}
	return b.String()
}

func fmtMs(v float64) string {
	switch {
	case v >= 100:
		return strconv.FormatFloat(v, 'f', 0, 64)
	case v >= 10:
		return strconv.FormatFloat(v, 'f', 1, 64)
	}
	return strconv.FormatFloat(v, 'f', 2, 64)
}

func containsInt(xs []int, v int) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}
