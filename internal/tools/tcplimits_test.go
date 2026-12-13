package tools

import (
	"strings"
	"testing"
)

const ssLimBefore = `State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
ESTAB 0      16384      127.0.0.1:33132    127.0.0.1:5211     users:(("iperf3",pid=267115,fd=5))
	 cubic wscale:7,7 rto:240 rtt:40.2/0.5 mss:32768 cwnd:10 busy:100000ms rwnd_limited:100000ms(100.0%) minrtt:40
ESTAB 0      0          10.0.0.5:443       203.0.113.8:51001  users:(("nginx",pid=900,fd=12))
	 cubic wscale:7,7 rto:224 rtt:22.0/1.2 mss:1448 cwnd:10 busy:9000ms rwnd_limited:8000ms(88.9%) minrtt:21
ESTAB 0      0          10.0.0.5:22        198.51.100.1:60000 users:(("sshd",pid=800,fd=4))
	 cubic wscale:7,7 rto:224 rtt:18.0/1.2 mss:1448 cwnd:10 busy:20ms minrtt:18
`

// 5 s later: iperf3 sent the whole time, always window-limited; nginx was
// limited long ago but idle now; sshd sent briefly.
const ssLimAfter = `State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
ESTAB 0      16384      127.0.0.1:33132    127.0.0.1:5211     users:(("iperf3",pid=267115,fd=5))
	 cubic wscale:7,7 rto:240 rtt:40.2/0.5 mss:32768 cwnd:10 busy:105000ms rwnd_limited:105000ms(100.0%) minrtt:40
ESTAB 0      0          10.0.0.5:443       203.0.113.8:51001  users:(("nginx",pid=900,fd=12))
	 cubic wscale:7,7 rto:224 rtt:22.0/1.2 mss:1448 cwnd:10 busy:9000ms rwnd_limited:8000ms(88.9%) minrtt:21
ESTAB 0      0          10.0.0.5:22        198.51.100.1:60000 users:(("sshd",pid=800,fd=4))
	 cubic wscale:7,7 rto:224 rtt:18.0/1.2 mss:1448 cwnd:10 busy:60ms minrtt:18
`

func TestTCPLimitAnalysis(t *testing.T) {
	env := testEnv(t, &fakeRunner{})
	writeFile(t, env.ProcRoot, "sys/net/ipv4/tcp_rmem", "4096\t16384\t16384\n")
	writeFile(t, env.ProcRoot, "sys/net/ipv4/tcp_wmem", "4096\t16384\t4194304\n")
	writeFile(t, env.ProcRoot, "sys/net/ipv4/tcp_adv_win_scale", "1\n")
	out := tcpLimitAnalysis(env.ProcRoot, parseSSInfo(ssLimBefore), parseSSInfo(ssLimAfter), 5, true)
	for _, want := range []string{
		"[warn] net.ipv4.tcp_rmem max is only 16 KB (kernel default 6.0 MB): every TCP connection's receive window stays below 8 KB",
		"iperf3(pid 267115) 127.0.0.1:33132 -> 127.0.0.1:5211: sending 100% of the window, limited by the PEER's receive window 100% of it (rwnd_limited); RTT 40.2 ms",
		"[warn] these connections move only window/RTT bytes per second",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	for _, not := range []string{"nginx", "sshd", "tcp_wmem max"} {
		if strings.Contains(out, not) {
			t.Errorf("%s must not be listed (limited only before the window / not limited / default size):\n%s", not, out)
		}
	}
}

func TestTCPLimitAnalysisHealthy(t *testing.T) {
	env := testEnv(t, &fakeRunner{})
	writeFile(t, env.ProcRoot, "sys/net/ipv4/tcp_rmem", "4096\t131072\t6291456\n")
	writeFile(t, env.ProcRoot, "sys/net/ipv4/tcp_wmem", "4096\t16384\t4194304\n")
	idle := parseSSInfo(ssLimBefore)
	out := tcpLimitAnalysis(env.ProcRoot, idle, idle, 5, true)
	if strings.Contains(out, "[warn]") || !strings.Contains(out, "none") {
		t.Errorf("no growth and default buffers must be quiet:\n%s", out)
	}
	if out := tcpLimitAnalysis(env.ProcRoot, nil, nil, 5, false); !strings.Contains(out, "ss -tinmp unavailable") {
		t.Errorf("ss failure not reported:\n%s", out)
	}
}

func TestTCPLimitWindowScalingOff(t *testing.T) {
	env := testEnv(t, &fakeRunner{})
	writeFile(t, env.ProcRoot, "sys/net/ipv4/tcp_window_scaling", "0\n")
	writeFile(t, env.ProcRoot, "sys/net/ipv4/tcp_moderate_rcvbuf", "0\n")
	writeFile(t, env.ProcRoot, "sys/net/ipv4/tcp_rmem", "4096\t87380\t262144\n")
	writeFile(t, env.ProcRoot, "sys/net/ipv4/tcp_wmem", "4096\t16384\t4194304\n")
	noWS := func(s string) string { return strings.ReplaceAll(s, "wscale:7,7 ", "") }
	out := tcpLimitAnalysis(env.ProcRoot, parseSSInfo(noWS(ssLimBefore)), parseSSInfo(noWS(ssLimAfter)), 5, true)
	for _, want := range []string{
		"[warn] net.ipv4.tcp_window_scaling is 0: new connections cannot negotiate window scaling, so their windows stop at 64 KB",
		"[warn] net.ipv4.tcp_moderate_rcvbuf is 0: receive-buffer autotuning is off, so receive buffers stay at the tcp_rmem default 85 KB",
		"limited by the PEER's receive window 100% of it (rwnd_limited); no window scaling negotiated (no wscale in ss): the window cannot exceed 64 KB; RTT 40.2 ms",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "tcp_rmem max is only") {
		t.Errorf("256 KB max is not flagged as small by itself:\n%s", out)
	}
}
