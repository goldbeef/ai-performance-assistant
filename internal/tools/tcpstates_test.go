package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// procAddr encodes ip:port the way /proc/net/tcp{,6} does.
func procAddr(ip string, port int) string {
	p := net.ParseIP(ip)
	raw := []byte(p.To4())
	if raw == nil {
		raw = []byte(p.To16())
	}
	var b strings.Builder
	for w := 0; w < len(raw); w += 4 {
		fmt.Fprintf(&b, "%02X%02X%02X%02X", raw[w+3], raw[w+2], raw[w+1], raw[w])
	}
	return fmt.Sprintf("%s:%04X", b.String(), port)
}

type sockLine struct {
	lip   string
	lport int
	rip   string
	rport int
	state uint8
	rxq   int
	inode uint64
}

func procTCP(socks []sockLine) string {
	var b strings.Builder
	b.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	for i, s := range socks {
		fmt.Fprintf(&b, "%4d: %s %s %02X 00000000:%08X 00:00000000 00000000  1000        0 %d 1 0000000000000000 20 4 30 10 -1\n",
			i, procAddr(s.lip, s.lport), procAddr(s.rip, s.rport), s.state, s.rxq, s.inode)
	}
	return b.String()
}

func writeFile(t *testing.T, root, name, data string) {
	t.Helper()
	p := filepath.Join(root, name)
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestParseHexAddr(t *testing.T) {
	for _, c := range []struct {
		in, ip string
		port   int
	}{
		{"0100007F:1F90", "127.0.0.1", 8080},
		{procAddr("10.1.2.3", 443), "10.1.2.3", 443},
		{procAddr("2001:db8::1", 53), "2001:db8::1", 53},
		{procAddr("::ffff:10.0.0.1", 80), "10.0.0.1", 80},
	} {
		ip, port, ok := parseHexAddr(c.in)
		if !ok || ip != c.ip || port != c.port {
			t.Errorf("%s -> %s %d %v, want %s %d", c.in, ip, port, ok, c.ip, c.port)
		}
	}
	if _, _, ok := parseHexAddr("zz:1"); ok {
		t.Error("bad hex accepted")
	}
}

// tcpScenario writes the "before" and "after" tables and returns the analysis.
func tcpScenario(t *testing.T, proc string, before, after []sockLine, twBefore, twAfter int64) string {
	t.Helper()
	netstat := func(tw int64) string {
		return fmt.Sprintf("TcpExt: TW TCPTimeWaitOverflow\nTcpExt: %d 0\n", tw)
	}
	writeFile(t, proc, "net/tcp", procTCP(before))
	writeFile(t, proc, "net/netstat", netstat(twBefore))
	b := takeTCPSnap(proc)
	writeFile(t, proc, "net/tcp", procTCP(after))
	writeFile(t, proc, "net/netstat", netstat(twAfter))
	a := takeTCPSnap(proc)
	return tcpStateAnalysis(proc, b, a)
}

func TestTCPStatesProblems(t *testing.T) {
	proc := t.TempDir()
	writeFile(t, proc, "sys/net/ipv4/ip_local_port_range", "32768\t60999\n")
	writeFile(t, proc, "sys/net/ipv4/tcp_max_tw_buckets", "21000\n")
	writeFile(t, proc, "sys/net/ipv4/tcp_tw_reuse", "2\n")
	// pid 42 "app" owns the CLOSE_WAIT sockets.
	writeFile(t, proc, "42/comm", "app\n")
	_ = os.MkdirAll(filepath.Join(proc, "42", "fd"), 0o755)

	listen := sockLine{lip: "0.0.0.0", lport: 8080, rip: "0.0.0.0", state: tcpListen, inode: 1}
	var before, after []sockLine
	before = append(before, listen)
	after = append(after, listen)
	for i := 0; i < 20000; i++ { // client TIME_WAIT to one MySQL server
		after = append(after, sockLine{lip: "10.0.0.5", lport: 32768 + i, rip: "10.0.0.9", rport: 3306, state: tcpTimeWait})
	}
	for i := 0; i < 50; i++ { // server-side TIME_WAIT
		after = append(after, sockLine{lip: "10.0.0.5", lport: 8080, rip: "10.0.1.1", rport: 40000 + i, state: tcpTimeWait})
	}
	for i := 0; i < 30; i++ { // CLOSE_WAIT leak on :8080, 25 of them already there at the start
		s := sockLine{lip: "10.0.0.5", lport: 8080, rip: "10.0.2.2", rport: 50000 + i, state: tcpCloseWait, inode: uint64(1000 + i)}
		if i < 3 {
			s.rxq = 100
		}
		if i < 25 {
			before = append(before, s)
		}
		after = append(after, s)
		if err := os.Symlink(fmt.Sprintf("socket:[%d]", 1000+i), filepath.Join(proc, "42", "fd", fmt.Sprint(10+i))); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 60; i++ { // unanswered connects
		after = append(after, sockLine{lip: "10.0.0.5", lport: 45000 + i, rip: "10.0.0.7", rport: 443, state: tcpSynSent})
	}
	// An IPv6 established connection goes into tcp6.
	writeFile(t, proc, "net/tcp6", procTCP([]sockLine{{lip: "2001:db8::5", lport: 22, rip: "2001:db8::9", rport: 50123, state: tcpEstablished}}))

	out := tcpScenario(t, proc, before, after, 0, 3000)
	wantAll(t, out,
		"[warn] TIME_WAIT to 10.0.0.9:3306 uses 20000 local ports, 71% of ip_local_port_range (28232): ephemeral port exhaustion risk",
		"tcp_tw_reuse=2 only covers loopback, not this destination. Fix with connection pooling/keep-alive; enable net.ipv4.tcp_tw_reuse=1; widen ip_local_port_range.",
		"[warn] TIME_WAIT 20050 is at 95% of tcp_max_tw_buckets (21000)",
		"[info] 3000 connections/s go through TIME_WAIT",
		"[warn] app(pid 42) holds 30 CLOSE_WAIT sockets (25 lasted the whole window, 3 still have unread data; total +5 during the window)",
		"[warn] 60 sockets in SYN_SENT: outgoing connects are not being answered",
		"10.0.0.7:443 ×60",
		"ESTABLISHED 1 1", // from tcp6 (present in both snapshots)
		"TIME_WAIT 0 20050",
		"CLOSE_WAIT 25 30",
		"settings: ip_local_port_range 32768-60999 (28232 ports), tcp_max_tw_buckets 21000, tcp_tw_reuse 2",
		"10.0.0.9:3306 20000 (71% of the port range)",
		":8080 50",
		"app(pid 42) :8080 30 25 3",
	)
	if strings.Contains(out, "[ok]") {
		t.Errorf("unexpected [ok]:\n%s", out)
	}
}

func TestTCPStatesHealthy(t *testing.T) {
	proc := t.TempDir()
	writeFile(t, proc, "sys/net/ipv4/ip_local_port_range", "32768 60999\n")
	writeFile(t, proc, "sys/net/ipv4/tcp_max_tw_buckets", "262144\n")
	var socks []sockLine
	socks = append(socks, sockLine{lip: "0.0.0.0", lport: 80, rip: "0.0.0.0", state: tcpListen, inode: 1})
	for i := 0; i < 500; i++ {
		socks = append(socks, sockLine{lip: "10.0.0.5", lport: 80, rip: "10.0.3.3", rport: 30000 + i, state: tcpTimeWait})
	}
	// Two short-lived CLOSE_WAITs whose owner cannot be resolved.
	socks = append(socks, sockLine{lip: "10.0.0.5", lport: 80, rip: "10.0.4.4", rport: 1, state: tcpCloseWait, inode: 77})
	cw := socks[len(socks)-1]
	out := tcpScenario(t, proc, append([]sockLine{}, socks[:len(socks)-1]...), append(socks, cw), 0, 10)
	wantAll(t, out,
		"[ok] no TIME_WAIT port pressure, CLOSE_WAIT leak or stuck handshakes.",
		"[info] TIME_WAIT 500 is normal for short connections",
		"unknown :80",
		"(some owners unknown",
	)
	if strings.Contains(out, "[warn]") {
		t.Errorf("healthy host must not warn:\n%s", out)
	}
}

func TestTCPStatsTool(t *testing.T) {
	fr := &fakeRunner{out: map[string]CmdResult{
		"sar": {Stdout: "Average:  active/s passive/s\n"},
		"ss":  {Stdout: "Total: 10\nTCP:   5 (estab 1, closed 0, orphaned 0, timewait 2)\n"},
	}}
	env := testEnv(t, fr)
	writeFile(t, env.ProcRoot, "net/tcp", procTCP([]sockLine{{lip: "127.0.0.1", lport: 22, rip: "127.0.0.1", rport: 5000, state: tcpEstablished}}))
	r := NewRegistry(env, Options{}).Execute(context.Background(), "tcp_stats", json.RawMessage(`{"duration":2}`))
	if r.IsError {
		t.Fatal(r.Output)
	}
	wantAll(t, r.Output, "# TCP connection states", "ESTABLISHED 1 1", "# sar -n TCP,ETCP", "Average: active/s", "timewait 2")
	if strings.Index(r.Output, "# TCP connection states") > strings.Index(r.Output, "# sar") {
		t.Error("state analysis must come before sar output")
	}
}
