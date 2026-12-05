package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Captured on the test VM (VirtualBox NAT peer: no wscale).
const ssVM = `State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
ESTAB 0      0          10.0.2.15:22       10.0.2.2:63437
	 cubic rto:201 rtt:0.573/0.597 ato:40 mss:1460 pmtu:1500 rcvmss:1460 advmss:1460 cwnd:7 ssthresh:5 bytes_sent:42955082 send 142687609bps lastsnd:1137 pacing_rate 171075848bps delivery_rate 199090904bps delivered:33859 app_limited busy:30041ms retrans:0/51 rcv_space:14600 rcv_ssthresh:72836 minrtt:0.083
ESTAB 0      0          10.0.2.15:22       10.0.2.2:63967
	 cubic rto:201 rtt:0.316/0.039 ato:40 mss:1460 cwnd:6 busy:12005ms rcv_space:14600 minrtt:0.177
ESTAB 0      0          127.0.0.1:5000     127.0.0.1:8080
	 cubic wscale:7,7 rto:200 rtt:0.02/0.01 mss:65483 cwnd:10 busy:5ms
`

const ssWAN = `State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
ESTAB 0      2896000    10.0.0.5:443       203.0.113.7:51000
	 cubic wscale:7,7 rto:224 rtt:20.1/1.2 mss:1448 cwnd:400 busy:9000ms rwnd_limited:3600ms(40.0%) sndbuf_limited:2700ms(30.0%) minrtt:19.8
ESTAB 0      0          10.0.0.5:443       203.0.113.8:51001
	 cubic rto:224 rtt:22.0/1.2 mss:1448 cwnd:10 busy:50ms rwnd_limited:40ms(80.0%) minrtt:21
ESTAB 0      0          10.0.0.5:22        198.51.100.1:60000
	 cubic rto:224 rtt:18.0/1.2 mss:1448 cwnd:10 busy:20ms minrtt:18
`

func tuningEnv(t *testing.T, ss string, sysctls map[string]string, speed string) *Env {
	t.Helper()
	fr := &fakeRunner{out: map[string]CmdResult{"ss": {Stdout: ss}}}
	env := testEnv(t, fr)
	for k, v := range sysctls {
		writeFile(t, env.ProcRoot, "sys/"+k, v+"\n")
	}
	if speed != "" {
		_ = os.MkdirAll(filepath.Join(env.SysRoot, "class", "net", "eth0", "device"), 0o755)
		writeFile(t, env.SysRoot, "class/net/eth0/speed", speed+"\n")
	}
	return env
}

var linuxDefaults = map[string]string{
	"net/ipv4/tcp_window_scaling":        "1",
	"net/ipv4/tcp_rmem":                  "4096\t131072\t6291456",
	"net/ipv4/tcp_wmem":                  "4096\t16384\t4194304",
	"net/ipv4/tcp_moderate_rcvbuf":       "1",
	"net/ipv4/tcp_adv_win_scale":         "1",
	"net/core/rmem_max":                  "212992",
	"net/core/wmem_max":                  "212992",
	"net/core/rmem_default":              "212992",
	"net/core/wmem_default":              "212992",
	"net/ipv4/tcp_mem":                   "42984\t57313\t85968",
	"net/ipv4/tcp_sack":                  "1",
	"net/ipv4/tcp_timestamps":            "1",
	"net/ipv4/tcp_slow_start_after_idle": "1",
	"net/ipv4/tcp_congestion_control":    "cubic",
}

func runTuning(t *testing.T, env *Env) string {
	t.Helper()
	old := pageSize
	pageSize = func() int { return 4096 }
	t.Cleanup(func() { pageSize = old })
	r := NewRegistry(env, Options{}).Execute(context.Background(), "tcp_tuning", json.RawMessage(`{}`))
	if r.IsError {
		t.Fatal(r.Output)
	}
	return r.Output
}

func TestTCPTuningDefaultsHealthyLAN(t *testing.T) {
	lan := strings.ReplaceAll(ssWAN, "rwnd_limited:3600ms(40.0%) sndbuf_limited:2700ms(30.0%) ", "")
	lan = strings.ReplaceAll(lan, "rwnd_limited:40ms(80.0%) ", "")
	lan = strings.NewReplacer("rtt:20.1/", "rtt:0.2/", "rtt:22.0/", "rtt:0.3/", "rtt:18.0/", "rtt:0.25/", "cubic rto", "cubic wscale:7,7 rto").Replace(lan)
	env := tuningEnv(t, lan, linuxDefaults, "10000")
	writeFile(t, env.ProcRoot, "net/sockstat", "sockets: used 100\nTCP: inuse 8 orphan 0 tw 0 alloc 10 mem 3\n")
	out := runTuning(t, env)
	wantAll(t, out,
		"[ok] buffer and window settings are not limiting",
		"tcp_rmem 4096 131072 6291456",
		"net.core.rmem_max 212992 cap for setsockopt SO_RCVBUF (not autotuned TCP)",
		"[info] net.core.rmem_max (208 KB) < tcp_rmem max (6.0 MB): fine for autotuned TCP",
		"link: eth0 10.0 Gbit/s; reference RTT 300µs (p90 RTT of 3 remote connections)",
		"receive (tcp_rmem max) 3.0 MB 25.2 Gbit/s 2.5 Gbit/s 503 Mbit/s 252 Mbit/s",
		"send (tcp_wmem max) 4.0 MB 33.6 Gbit/s",
		"in use 12 KB",
		"3 established (3 remote, 0 loopback)",
	)
	if strings.Contains(out, "[warn]") {
		t.Errorf("defaults on a LAN must not warn:\n%s", out)
	}
}

func TestTCPTuningBadSettingsWAN(t *testing.T) {
	bad := map[string]string{}
	for k, v := range linuxDefaults {
		bad[k] = v
	}
	bad["net/ipv4/tcp_window_scaling"] = "0"
	bad["net/ipv4/tcp_moderate_rcvbuf"] = "0"
	bad["net/ipv4/tcp_rmem"] = "4096 87380 262144"
	bad["net/ipv4/tcp_sack"] = "0"
	env := tuningEnv(t, ssWAN, bad, "10000")
	writeFile(t, env.ProcRoot, "net/sockstat", "TCP: inuse 8000 orphan 0 tw 0 alloc 9000 mem 60000\n")
	writeFile(t, env.ProcRoot, "net/snmp", "Udp: InDatagrams RcvbufErrors\nUdp: 100 42\n")
	out := runTuning(t, env)
	wantAll(t, out,
		"[warn] tcp_window_scaling=0: every TCP window is capped at 64 KB, i.e. 52 Mbit/s per connection at 10 ms RTT",
		"[warn] tcp_moderate_rcvbuf=0: receive-buffer autotuning is off, so receive buffers stay at 85 KB (tcp_rmem default)",
		"[warn] net.core.rmem_max is 208 KB and UDP has dropped 42 datagrams",
		"[warn] tcp_sack=0",
		"[warn] TCP is using 234.4 MB, above the tcp_mem pressure threshold (223.9 MB)",
		"[warn] 1 connections spent >=10% of their sending time limited by the PEER's receive window (rwnd_limited): 10.0.0.5:443->203.0.113.7:51000 40% of 9000ms busy",
		"[warn] 1 connections are limited by THIS host's send buffer (sndbuf_limited time >=10%, or the buffer is full and smaller than the congestion window): 10.0.0.5:443->203.0.113.7:51000 30% of 9000ms busy",
		"window scaling is OFF: windows are capped at 64 KB",
		"remote RTT ms: p50 20.10, p90 22.00, max 22.00",
	)
	// With scaling off globally, the buffer-ceiling and per-connection "no wscale" signals are redundant.
	if strings.Contains(out, "allows a window of") {
		t.Errorf("ceiling warnings must be skipped when scaling is off:\n%s", out)
	}
	if strings.Contains(out, "have no window scaling") {
		t.Errorf("no-wscale signal must be skipped when scaling is off:\n%s", out)
	}
	// 203.0.113.8 has only 50ms busy: too little to judge.
	if strings.Contains(out, "203.0.113.8:51001 80%") {
		t.Errorf("short-busy connection must be ignored:\n%s", out)
	}
}

func TestTCPTuningMissingWscaleOnVM(t *testing.T) {
	env := tuningEnv(t, ssVM, linuxDefaults, "1000")
	out := runTuning(t, env)
	wantAll(t, out,
		"[info] 2 of 2 remote connections have no window scaling (no wscale in ss)",
		"capped at 64 KB whatever tcp_rmem says, i.e. 915 Mbit/s at their p90 RTT of 0.6 ms. Peers: 10.0.2.2 ×2. Little impact at this RTT",
		"3 established (2 remote, 1 loopback)",
	)
	conns := parseSSInfo(ssVM)
	if len(conns) != 3 || conns[0].rttMs != 0.573 || conns[0].busyMs != 30041 || conns[0].wscale || !conns[2].wscale || !conns[2].loopback {
		t.Errorf("parse: %+v", conns)
	}
}

func TestEffectiveWindow(t *testing.T) {
	for _, c := range []struct {
		buf, scale int64
		scaling    bool
		want       int64
	}{
		{6291456, 1, true, 3145728},
		{6291456, 2, true, 4718592},
		{6291456, -2, true, 1572864},
		{6291456, 1, false, 65535},
	} {
		if got := effectiveWindow(c.buf, c.scale, c.scaling); got != c.want {
			t.Errorf("effectiveWindow(%d,%d,%v) = %d, want %d", c.buf, c.scale, c.scaling, got, c.want)
		}
	}
}

func TestTCPTuningSmallRmemOnFastLink(t *testing.T) {
	small := map[string]string{}
	for k, v := range linuxDefaults {
		small[k] = v
	}
	small["net/ipv4/tcp_rmem"] = "4096 87380 262144"
	wan := strings.NewReplacer("rwnd_limited:3600ms(40.0%) sndbuf_limited:2700ms(30.0%) ", "", "cubic rto", "cubic wscale:7,7 rto").Replace(ssWAN)
	out := runTuning(t, tuningEnv(t, wan, small, "10000"))
	wantAll(t, out,
		"[warn] receive (tcp_rmem max) allows a window of 128 KB: one connection reaches at most 48 Mbit/s at 22ms RTT (p90 RTT of 3 remote connections), below the 10.0 Gbit/s link (eth0). The bandwidth-delay product is 26.2 MB; raise the max to at least 52.5 MB.",
		"[warn] send (tcp_wmem max) allows a window of 4.0 MB: one connection reaches at most 1.5 Gbit/s at 22ms RTT",
	)
}

func TestTCPTuningMissingWscaleLongRTT(t *testing.T) {
	// Same peers without wscale, but 20 ms away on a 10G link: window-limited.
	far := strings.NewReplacer("rtt:0.573/", "rtt:20.0/", "rtt:0.316/", "rtt:18.0/").Replace(ssVM)
	out := runTuning(t, tuningEnv(t, far, linuxDefaults, "10000"))
	wantAll(t, out, "[warn] 2 of 2 remote connections have no window scaling", "i.e. 26 Mbit/s at their p90 RTT of 20.0 ms", "so these connections are window-limited")
}

// Captured on the VM: SO_SNDBUF=16384 sender over a 10 ms loopback. The
// kernel reports app_limited and no sndbuf_limited, but skmem shows it.
const ssSmallSndbuf = `State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
ESTAB 0      65536      127.0.0.1:39554    127.0.0.1:19101
	 skmem:(r0,rb131072,t0,tb32768,f2176,w67456,o0,bl0,d0) cubic wscale:7,7 rto:212 rtt:11.084/0.196 mss:65483 pmtu:65535 rcvmss:536 advmss:65483 cwnd:10 bytes_sent:23658443 send 472630819bps lastsnd:7 app_limited busy:3960ms unacked:2 rcv_space:65495 minrtt:10.045
ESTAB 0      0          127.0.0.1:39555    127.0.0.1:19102
	 skmem:(r0,rb131072,t0,tb87040,f0,w0,o0,bl0,d0) cubic wscale:7,7 rtt:0.05/0.01 mss:65483 cwnd:10 busy:3000ms
`

func TestTCPTuningSndbufFromSkmem(t *testing.T) {
	out := runTuning(t, tuningEnv(t, ssSmallSndbuf, linuxDefaults, ""))
	wantAll(t, out, "[warn] 1 connections are limited by THIS host's send buffer", "127.0.0.1:39554->127.0.0.1:19101 send buffer 32 KB full while cwnd x mss = 639 KB", "send-buffer limited: 1")
	if strings.Contains(out, "39555") {
		t.Errorf("idle connection with an empty buffer must not be flagged:\n%s", out)
	}
}

// Receiving side: three full buffers for three different reasons, one healthy.
const ssReceiver = `State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
ESTAB 16384  0          127.0.0.1:19100    127.0.0.1:34842 users:(("collector",pid=123,fd=4))
	 skmem:(r16640,rb16384,t0,tb2626560,f3840,w0,o0,bl0,d0) cubic wscale:7,7 rtt:0.03/0.01 mss:32768 cwnd:10 rcv_space:14600
ESTAB 6000000 0         10.0.0.5:9000      10.0.0.9:40000  users:(("collector",pid=123,fd=5))
	 skmem:(r6291456,rb6291456,t0,tb87040,f0,w0,o0,bl0,d0) cubic wscale:7,7 rtt:5.0/0.2 mss:1448 cwnd:10
ESTAB 900000 0          10.0.0.5:9001      10.0.0.8:40001  users:(("ingest",pid=456,fd=7))
	 skmem:(r1000000,rb1048576,t0,tb87040,f0,w0,o0,bl0,d0) cubic wscale:7,7 rtt:5.0/0.2 mss:1448 cwnd:10
ESTAB 100    0          10.0.0.5:9002      10.0.0.7:40002  users:(("ingest",pid=456,fd=8))
	 skmem:(r4096,rb1048576,t0,tb87040,f0,w0,o0,bl0,d0) cubic wscale:7,7 rtt:5.0/0.2 mss:1448 cwnd:10
ESTAB 70000  0          10.0.0.5:9003      10.0.0.6:40003
	 skmem:(r131072,rb131072,t0,tb87040,f0,w0,o0,bl0,d0) cubic wscale:7,7 rtt:5.0/0.2 mss:1448 cwnd:10
`

func TestTCPTuningReceiveBufferFull(t *testing.T) {
	out := runTuning(t, tuningEnv(t, ssReceiver, linuxDefaults, ""))
	wantAll(t, out,
		"[warn] collector(pid 123): 2 connections have a full receive buffer (5.7 MB unread in Recv-Q)",
		"1 with a buffer below tcp_rmem default (128 KB): the application set SO_RCVBUF, which pins the size and disables autotuning, capped at 2 x net.core.rmem_max = 416 KB",
		"1 already grown to tcp_rmem max (6.0 MB): the application reads slower than data arrives",
		"127.0.0.1:19100<-127.0.0.1:34842 Recv-Q 16 KB, rb 16 KB (pinned)",
		"[warn] ingest(pid 456): 1 connections have a full receive buffer (879 KB unread in Recv-Q)",
		"1 with autotuning still below max: the application is not reading fast enough",
		"[warn] unknown process: 1 connections have a full receive buffer",
		"receive buffer full: 4",
	)
	// 10.0.0.7: Recv-Q 100 but r far below rb, not full.
	if strings.Contains(out, "10.0.0.5:9002<-") {
		t.Errorf("connection with a nearly empty buffer must not be flagged:\n%s", out)
	}
	c := parseSSInfo(ssReceiver)[0]
	if c.recvQ != 16384 || c.rqueued != 16640 || c.rcvbuf != 16384 || c.proc != "collector(pid 123)" {
		t.Errorf("parse: %+v", c)
	}
}

// Captured on the VM: SO_RCVBUF=8192, slow reader. The sender is stalled
// (rwnd_limited 100%) although r is only 81% of rb.
const ssPinnedRcvbuf = `State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
ESTAB 7168   0          127.0.0.1:19110    127.0.0.1:45958 users:(("python3",pid=17542,fd=4))
	 skmem:(r13248,rb16384,t0,tb2626560,f3136,w0,o0,bl0,d0) cubic wscale:7,0 rto:221 rtt:0.015/0.007 ato:49 mss:32768 rcvmss:4096 cwnd:10 app_limited rcv_rtt:0.568 rcv_space:8192 rcv_ssthresh:9159 minrtt:0.015
`

func TestTCPTuningPinnedRcvbufOnVM(t *testing.T) {
	out := runTuning(t, tuningEnv(t, ssPinnedRcvbuf, linuxDefaults, ""))
	wantAll(t, out, "[warn] python3(pid 17542): 1 connections have a full receive buffer", "the application set SO_RCVBUF, which pins the size", "rb 16 KB (pinned)")
}
