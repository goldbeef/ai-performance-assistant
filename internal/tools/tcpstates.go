package tools

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// TCP connection-state analysis for tcp_stats: TIME_WAIT, CLOSE_WAIT and
// other non-established states, from two snapshots of /proc/net/tcp{,6}
// taken before and after the sar window.

const (
	tcpEstablished = 0x01
	tcpSynSent     = 0x02
	tcpSynRecv     = 0x03
	tcpFinWait1    = 0x04
	tcpFinWait2    = 0x05
	tcpTimeWait    = 0x06
	tcpClose       = 0x07
	tcpCloseWait   = 0x08
	tcpLastAck     = 0x09
	tcpListen      = 0x0A
	tcpClosing     = 0x0B
	tcpNewSynRecv  = 0x0C
)

var tcpStateNames = map[uint8]string{
	tcpEstablished: "ESTABLISHED", tcpSynSent: "SYN_SENT", tcpSynRecv: "SYN_RECV", tcpFinWait1: "FIN_WAIT1",
	tcpFinWait2: "FIN_WAIT2", tcpTimeWait: "TIME_WAIT", tcpClose: "CLOSE", tcpCloseWait: "CLOSE_WAIT",
	tcpLastAck: "LAST_ACK", tcpListen: "LISTEN", tcpClosing: "CLOSING", tcpNewSynRecv: "NEW_SYN_RECV",
}

var tcpStateOrder = []uint8{tcpEstablished, tcpListen, tcpSynSent, tcpSynRecv, tcpNewSynRecv, tcpFinWait1, tcpFinWait2,
	tcpTimeWait, tcpCloseWait, tcpLastAck, tcpClosing, tcpClose}

type tcpSock struct {
	state        uint8
	lip, rip     string
	lport, rport int
	txq, rxq     int64
	inode        uint64
}

func (s tcpSock) tuple() string {
	return fmt.Sprintf("%s:%d>%s:%d", s.lip, s.lport, s.rip, s.rport)
}

func (s tcpSock) remote() string { return net.JoinHostPort(s.rip, strconv.Itoa(s.rport)) }

type tcpSnap struct {
	socks []tcpSock
	ok    bool
	tw    int64 // TcpExt.TW: TIME_WAIT sockets that finished (cumulative)
	twOvf int64 // TcpExt.TCPTimeWaitOverflow
	at    time.Time
}

func takeTCPSnap(procRoot string) tcpSnap {
	s := tcpSnap{at: time.Now()}
	for _, f := range []string{"tcp", "tcp6"} {
		socks, err := readProcNetTCP(filepath.Join(procRoot, "net", f))
		if err == nil {
			s.ok = true
			s.socks = append(s.socks, socks...)
		}
	}
	if data, err := os.ReadFile(filepath.Join(procRoot, "net", "netstat")); err == nil {
		m := parseSNMP(string(data))
		s.tw, s.twOvf = m["TcpExt.TW"], m["TcpExt.TCPTimeWaitOverflow"]
	}
	return s
}

// readProcNetTCP parses /proc/net/tcp or tcp6:
//
//	sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode
//	0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 12345 ...
func readProcNetTCP(path string) ([]tcpSock, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []tcpSock
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fl := strings.Fields(sc.Text())
		if len(fl) < 10 {
			continue
		}
		lip, lport, ok1 := parseHexAddr(fl[1])
		rip, rport, ok2 := parseHexAddr(fl[2])
		st, err := strconv.ParseUint(fl[3], 16, 8)
		if !ok1 || !ok2 || err != nil {
			continue
		}
		s := tcpSock{state: uint8(st), lip: lip, lport: lport, rip: rip, rport: rport}
		if tq, rq, ok := strings.Cut(fl[4], ":"); ok {
			s.txq, _ = strconv.ParseInt(tq, 16, 64)
			s.rxq, _ = strconv.ParseInt(rq, 16, 64)
		}
		s.inode, _ = strconv.ParseUint(fl[9], 10, 64)
		out = append(out, s)
	}
	return out, sc.Err()
}

// parseHexAddr decodes "0100007F:1F90" (IPv4) or a 32-hex-digit IPv6
// address; each 32-bit word is in host (little-endian) byte order.
func parseHexAddr(s string) (string, int, bool) {
	a, p, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return "", 0, false
	}
	raw, err := hex.DecodeString(a)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return "", 0, false
	}
	ip := make(net.IP, len(raw))
	for w := 0; w < len(raw); w += 4 {
		ip[w], ip[w+1], ip[w+2], ip[w+3] = raw[w+3], raw[w+2], raw[w+1], raw[w]
	}
	return ip.String(), int(port), true
}

// sockOwners maps socket inodes to "comm(pid N)" by scanning /proc/*/fd,
// stopping when all wanted inodes are found or the time budget runs out.
func sockOwners(procRoot string, want map[uint64]bool, budget time.Duration) (map[uint64]string, bool) {
	owners := map[uint64]string{}
	if len(want) == 0 {
		return owners, true
	}
	deadline := time.Now().Add(budget)
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return owners, false
	}
	complete := true
	for _, ent := range ents {
		pid, err := strconv.Atoi(ent.Name())
		if err != nil {
			continue
		}
		if time.Now().After(deadline) {
			complete = false
			break
		}
		fdDir := filepath.Join(procRoot, ent.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue // exited, or not ours without root
		}
		comm := ""
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			ino, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]"), 10, 64)
			if err != nil || !want[ino] {
				continue
			}
			if comm == "" {
				c, _ := os.ReadFile(filepath.Join(procRoot, ent.Name(), "comm"))
				comm = firstNonEmpty(strings.TrimSpace(string(c)), "?")
			}
			owners[ino] = fmt.Sprintf("%s(pid %d)", comm, pid)
		}
		if len(owners) == len(want) {
			break
		}
	}
	return owners, complete
}

type portRange struct{ lo, hi int }

func (r portRange) size() int      { return r.hi - r.lo + 1 }
func (r portRange) has(p int) bool { return p >= r.lo && p <= r.hi }
func (r portRange) valid() bool    { return r.lo > 0 && r.hi >= r.lo }
func (r portRange) String() string { return fmt.Sprintf("%d-%d", r.lo, r.hi) }
func readSysctlInt(procRoot, name string) (int64, bool) {
	data, err := os.ReadFile(filepath.Join(procRoot, "sys", filepath.FromSlash(name)))
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	return v, err == nil
}

func readPortRange(procRoot string) portRange {
	data, err := os.ReadFile(filepath.Join(procRoot, "sys", "net", "ipv4", "ip_local_port_range"))
	if err != nil {
		return portRange{}
	}
	f := strings.Fields(string(data))
	if len(f) != 2 {
		return portRange{}
	}
	lo, _ := strconv.Atoi(f[0])
	hi, _ := strconv.Atoi(f[1])
	return portRange{lo, hi}
}

type kc struct {
	k string
	n int
}

func topCounts(m map[string]int, n int) []kc {
	var out []kc
	for k, v := range m {
		out = append(out, kc{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].n != out[j].n {
			return out[i].n > out[j].n
		}
		return out[i].k < out[j].k
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// tcpStateAnalysis renders the connection-state section.
func tcpStateAnalysis(procRoot string, before, after tcpSnap) string {
	var b strings.Builder
	if !after.ok {
		return "# TCP connection states\n(/proc/net/tcp unavailable)\n"
	}
	dur := max(1, after.at.Sub(before.at).Seconds())
	var signals []string
	warn := func(f string, a ...any) { signals = append(signals, "[warn] "+fmt.Sprintf(f, a...)) }
	info := func(f string, a ...any) { signals = append(signals, "[info] "+fmt.Sprintf(f, a...)) }

	count := func(s tcpSnap) map[uint8]int {
		m := map[uint8]int{}
		for _, x := range s.socks {
			m[x.state]++
		}
		return m
	}
	cb, ca := count(before), count(after)
	listenPorts := map[int]bool{}
	for _, x := range after.socks {
		if x.state == tcpListen {
			listenPorts[x.lport] = true
		}
	}
	pr := readPortRange(procRoot)

	// ---- TIME_WAIT ----
	var tb strings.Builder
	tw := ca[tcpTimeWait]
	clientTW := map[string]int{} // remote endpoint -> TIME_WAIT from our ephemeral ports
	serverTW := map[string]int{} // local listening port -> TIME_WAIT (we closed first as a server)
	for _, x := range after.socks {
		if x.state != tcpTimeWait {
			continue
		}
		if listenPorts[x.lport] {
			serverTW[fmt.Sprintf(":%d", x.lport)]++
		} else {
			clientTW[x.remote()]++
		}
	}
	twRate := float64(max(0, after.tw-before.tw)) / dur
	maxTW, haveMaxTW := readSysctlInt(procRoot, "net/ipv4/tcp_max_tw_buckets")
	reuse, haveReuse := readSysctlInt(procRoot, "net/ipv4/tcp_tw_reuse")
	fmt.Fprintf(&tb, "TIME_WAIT: %d now (%+d over the window); %.1f/s finished their 60 s wait (TcpExt.TW)\n", tw, tw-cb[tcpTimeWait], twRate)
	var settings []string
	if pr.valid() {
		settings = append(settings, fmt.Sprintf("ip_local_port_range %s (%d ports)", pr, pr.size()))
	}
	if haveMaxTW {
		settings = append(settings, fmt.Sprintf("tcp_max_tw_buckets %d", maxTW))
	}
	if haveReuse {
		settings = append(settings, fmt.Sprintf("tcp_tw_reuse %d", reuse))
	}
	if len(settings) > 0 {
		tb.WriteString("settings: " + strings.Join(settings, ", ") + "\n")
	}
	if len(clientTW) > 0 {
		tb.WriteString("as client (local ephemeral port -> remote), top destinations:\n")
		for _, x := range topCounts(clientTW, 5) {
			share := ""
			if pr.valid() {
				share = fmt.Sprintf("  (%.0f%% of the port range)", 100*float64(x.n)/float64(pr.size()))
			}
			fmt.Fprintf(&tb, "  %-40s %8d%s\n", x.k, x.n, share)
		}
	}
	if len(serverTW) > 0 {
		tb.WriteString("as server (we closed first), by local port:\n")
		for _, x := range topCounts(serverTW, 5) {
			fmt.Fprintf(&tb, "  %-40s %8d\n", x.k, x.n)
		}
	}
	if top := topCounts(clientTW, 1); len(top) > 0 && pr.valid() {
		share := float64(top[0].n) / float64(pr.size())
		loopback := strings.HasPrefix(top[0].k, "127.") || strings.HasPrefix(top[0].k, "[::1]")
		reuseNote, reuseFix := "tcp_tw_reuse is off", " enable net.ipv4.tcp_tw_reuse=1;"
		switch {
		case haveReuse && reuse == 1, haveReuse && reuse == 2 && loopback:
			reuseNote, reuseFix = "tcp_tw_reuse already lets connect() reuse TIME_WAIT ports older than 1 s, so exhaustion needs a very high connection rate", ""
		case haveReuse && reuse == 2:
			reuseNote = "tcp_tw_reuse=2 only covers loopback, not this destination"
		}
		switch {
		case share >= 0.5:
			warn("TIME_WAIT to %s uses %d local ports, %.0f%% of ip_local_port_range (%d): ephemeral port exhaustion risk, connect() fails with EADDRNOTAVAIL (\"Cannot assign requested address\"); %s. Fix with connection pooling/keep-alive;%s widen ip_local_port_range.",
				top[0].k, top[0].n, 100*share, pr.size(), reuseNote, reuseFix)
		case share >= 0.2:
			info("TIME_WAIT to %s uses %.0f%% of ip_local_port_range: many short-lived outgoing connections to one destination; %s.", top[0].k, 100*share, reuseNote)
		}
	}
	if haveMaxTW && maxTW > 0 && float64(tw) >= 0.9*float64(maxTW) {
		warn("TIME_WAIT %d is at %.0f%% of tcp_max_tw_buckets (%d): extra TIME_WAIT sockets are destroyed immediately (kernel log \"time wait bucket table overflow\"), losing their protection against stray old segments.", tw, 100*float64(tw)/float64(maxTW), maxTW)
	}
	if v := after.twOvf - before.twOvf; v > 0 {
		warn("TCPTimeWaitOverflow +%d during the window: tcp_max_tw_buckets was hit.", v)
	}
	if twRate >= 1000 {
		info("%.0f connections/s go through TIME_WAIT: heavy use of short-lived connections; keep-alive or pooling saves handshakes and ports.", twRate)
	}
	if tw > 0 && len(signals) == 0 {
		info("TIME_WAIT %d is normal for short connections (each costs little memory); it only matters near the port-range or tcp_max_tw_buckets limits, which are not reached.", tw)
	}

	// ---- CLOSE_WAIT ----
	var wb strings.Builder
	cw := ca[tcpCloseWait]
	beforeCW := map[string]bool{}
	for _, x := range before.socks {
		if x.state == tcpCloseWait {
			beforeCW[x.tuple()] = true
		}
	}
	fmt.Fprintf(&wb, "CLOSE_WAIT: %d now (%+d over the window)\n", cw, cw-cb[tcpCloseWait])
	if cw > 0 {
		want := map[uint64]bool{}
		for _, x := range after.socks {
			if x.state == tcpCloseWait && x.inode != 0 {
				want[x.inode] = true
			}
		}
		owners, complete := sockOwners(procRoot, want, 2*time.Second)
		type grp struct {
			owner, port      string
			n, kept, withRxQ int
		}
		groups := map[string]*grp{}
		for _, x := range after.socks {
			if x.state != tcpCloseWait {
				continue
			}
			owner := owners[x.inode]
			if owner == "" {
				owner = "unknown"
			}
			port := fmt.Sprintf(":%d", x.lport)
			if !listenPorts[x.lport] {
				port = "->" + x.remote() // we are the client
			}
			k := owner + " " + port
			g := groups[k]
			if g == nil {
				g = &grp{owner: owner, port: port}
				groups[k] = g
			}
			g.n++
			if beforeCW[x.tuple()] {
				g.kept++
			}
			if x.rxq > 0 {
				g.withRxQ++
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
			return list[i].owner+list[i].port < list[j].owner+list[j].port
		})
		fmt.Fprintf(&wb, "  %-28s %-26s %8s %10s %10s\n", "PROCESS", "PORT/PEER", "COUNT", "WHOLE_WIN", "RECV_Q>0")
		for i, g := range list {
			if i == 10 {
				fmt.Fprintf(&wb, "  (%d more groups)\n", len(list)-i)
				break
			}
			fmt.Fprintf(&wb, "  %-28s %-26s %8d %10d %10d\n", g.owner, g.port, g.n, g.kept, g.withRxQ)
		}
		wb.WriteString("  WHOLE_WIN = present at the start and the end of the window; RECV_Q>0 = unread data left in the socket\n")
		if !complete || len(owners) < len(want) {
			wb.WriteString("  (some owners unknown: process exited, or reading other users' /proc/<pid>/fd needs root)\n")
		}

		// Signals per process (owner), summed over ports.
		byOwner := map[string]*grp{}
		for _, g := range list {
			o := byOwner[g.owner]
			if o == nil {
				o = &grp{owner: g.owner}
				byOwner[g.owner] = o
			}
			o.n += g.n
			o.kept += g.kept
			o.withRxQ += g.withRxQ
		}
		owners2 := make([]*grp, 0, len(byOwner))
		for _, o := range byOwner {
			owners2 = append(owners2, o)
		}
		sort.Slice(owners2, func(i, j int) bool { return owners2[i].n > owners2[j].n })
		growth := cw - cb[tcpCloseWait]
		for _, o := range owners2 {
			if o.n < 20 && !(o.kept > 0 && growth > 0) {
				continue
			}
			extra := ""
			if o.withRxQ > 0 {
				extra = fmt.Sprintf(", %d still have unread data", o.withRxQ)
			}
			warn("%s holds %d CLOSE_WAIT sockets (%d lasted the whole window%s; total %+d during the window): the peer closed but the application never called close(). Usually a connection/fd leak (missing close on an error path, connection pool not discarding dead connections) or worker threads stuck elsewhere; each one keeps an fd. Check the fd count against its limit (process_info) and where its threads block (offcpu_profile).",
				o.owner, o.n, o.kept, extra, growth)
			if len(signals) >= 6 {
				break
			}
		}
		if cw > 0 && cw < 20 && growth <= 0 {
			info("CLOSE_WAIT %d, not growing: may be transient (the application is about to close them); recheck if the count rises.", cw)
		}
	}

	// ---- other states ----
	remoteTop := func(state uint8) string {
		m := map[string]int{}
		for _, x := range after.socks {
			if x.state == state {
				m[x.remote()]++
			}
		}
		var parts []string
		for _, x := range topCounts(m, 3) {
			parts = append(parts, fmt.Sprintf("%s ×%d", x.k, x.n))
		}
		return strings.Join(parts, ", ")
	}
	if n := ca[tcpSynSent]; n >= 50 {
		warn("%d sockets in SYN_SENT: outgoing connects are not being answered (peer down, SYN dropped by a firewall, or the peer's accept queue full). Top: %s.", n, remoteTop(tcpSynSent))
	}
	if n := ca[tcpSynRecv] + ca[tcpNewSynRecv]; n >= 100 {
		info("%d half-open connections (SYN_RECV): handshakes not completing; a SYN flood or clients that do not finish the handshake. Check ListenDrops/TCPReqQFullDrop in net_drops and net.ipv4.tcp_syncookies.", n)
	}
	if n := ca[tcpFinWait2]; n >= 1000 {
		fin, _ := readSysctlInt(procRoot, "net/ipv4/tcp_fin_timeout")
		info("%d sockets in FIN_WAIT2: we closed, the peer has not; orphaned ones expire after tcp_fin_timeout (%d s). Top peers: %s.", n, fin, remoteTop(tcpFinWait2))
	}
	if n := ca[tcpFinWait1] + ca[tcpLastAck] + ca[tcpClosing]; n >= 100 {
		info("%d sockets waiting for the peer to ACK our FIN (FIN_WAIT1/LAST_ACK/CLOSING): peers gone, or data stuck behind a zero window.", n)
	}

	// ---- assemble ----
	fmt.Fprintf(&b, "# TCP connection states (/proc/net/tcp + tcp6, snapshots %.0fs apart)\n", dur)
	b.WriteString("\n## Signals\n")
	hasWarn := false
	for _, s := range signals {
		hasWarn = hasWarn || strings.HasPrefix(s, "[warn]")
	}
	if !hasWarn {
		b.WriteString("[ok] no TIME_WAIT port pressure, CLOSE_WAIT leak or stuck handshakes.\n")
	}
	for _, s := range signals {
		b.WriteString(s + "\n")
	}
	b.WriteString("\n## Count by state\n")
	fmt.Fprintf(&b, "%-14s %10s %10s\n", "STATE", "START", "END")
	for _, st := range tcpStateOrder {
		if cb[st] == 0 && ca[st] == 0 {
			continue
		}
		fmt.Fprintf(&b, "%-14s %10d %10d\n", tcpStateNames[st], cb[st], ca[st])
	}
	b.WriteString("\n## TIME_WAIT\n")
	b.WriteString(tb.String())
	b.WriteString("\n## CLOSE_WAIT\n")
	b.WriteString(wb.String())
	return b.String()
}

// tcpStats is the tcp_stats tool: connection-state analysis around the sar
// window, then sar and ss -s.
func tcpStats(ctx context.Context, e *Env, in Input) (string, error) {
	before := takeTCPSnap(e.ProcRoot)
	ssBefore, ok1 := ssSnapshot(ctx, e)
	t0 := time.Now()
	sarOut, sarErr := runOne(ctx, e, sampled([]string{"sar"}, in.Duration, "-n", "TCP,ETCP", "1", strconv.Itoa(in.Duration)))
	if sarErr != nil && sarOut == "" && ctx.Err() == nil {
		// sar missing: still wait so the state snapshots span the window.
		if err := waitFn(ctx, time.Duration(in.Duration)*time.Second); err != nil {
			return "", err
		}
	}
	after := takeTCPSnap(e.ProcRoot)
	ssAfter, ok2 := ssSnapshot(ctx, e)
	secs := time.Since(t0).Seconds()

	var b strings.Builder
	b.WriteString(tcpStateAnalysis(e.ProcRoot, before, after))
	b.WriteString(tcpLimitAnalysis(e.ProcRoot, ssBefore, ssAfter, secs, ok1 && ok2))
	b.WriteString("\n# sar -n TCP,ETCP\n")
	if sarErr != nil {
		fmt.Fprintf(&b, "sar: %v\n", sarErr)
	}
	b.WriteString(sarOut)
	out, err := runOne(ctx, e, Command{Names: []string{"ss"}, Args: []string{"-s"}, Timeout: 5 * time.Second})
	if err != nil {
		fmt.Fprintf(&b, "ss: %v\n", err)
	}
	b.WriteString(out)
	return b.String(), nil
}
