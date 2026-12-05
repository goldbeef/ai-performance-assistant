package tools

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Captured on the VM (kernel 6.8, iproute2 5.15) with netem delay 20ms loss 3% on lo,
// plus three synthetic remote connections (RTO backoff, WAN, queueing).
const ssConnAfter = `State Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
ESTAB 0      0          127.0.0.1:45126    127.0.0.1:19100 users:(("python3",pid=34793,fd=6))
	 ts sack cubic wscale:7,7 rto:240 rtt:39.983/3.177 mss:65483 pmtu:65535 rcvmss:536 advmss:65483 cwnd:6 ssthresh:5 bytes_sent:25721791 bytes_retrans:1342399 bytes_acked:24379393 segs_out:441 segs_in:341 data_segs_out:434 send 78613011bps lastsnd:427 lastrcv:4624 lastack:384 pacing_rate 94335016bps delivery_rate 58873024bps delivered:415 busy:4240ms rwnd_limited:153ms(3.6%) retrans:0/22 dsack_dups:3 reordering:8 reord_seen:79 rcv_space:65495 rcv_ssthresh:65495 minrtt:31.353
ESTAB 0      0          127.0.0.1:45120    127.0.0.1:19100 users:(("python3",pid=34793,fd=5))
	 ts sack cubic wscale:7,7 rto:248 rtt:47.952/10.863 mss:65483 pmtu:65535 rcvmss:536 advmss:65483 cwnd:8 ssthresh:7 bytes_sent:25297054 bytes_retrans:917662 bytes_acked:24379393 segs_out:472 segs_in:383 data_segs_out:463 send 87398065bps lastsnd:596 lastrcv:4664 lastack:556 pacing_rate 104877400bps delivery_rate 47605600bps delivered:451 busy:2681ms rwnd_limited:118ms(4.4%) retrans:0/15 dsack_dups:3 reordering:20 reord_seen:144 rcv_space:65495 rcv_ssthresh:65495 minrtt:30.471
ESTAB 0      0          10.0.2.15:22        10.0.2.2:63437 users:(("sshd",pid=5207,fd=4),("sshd",pid=5128,fd=4)) timer:(keepalive,61min,0)
	 cubic rto:206 rtt:2.215/2.161 ato:40 mss:1460 pmtu:1500 rcvmss:1460 advmss:1460 cwnd:8 ssthresh:6 bytes_sent:56245622 bytes_retrans:66580 bytes_acked:56154470 bytes_received:41942 segs_out:45521 segs_in:45516 data_segs_out:44438 data_segs_in:1099 send 42185102bps lastsnd:2156 lastrcv:11188 lastack:2156 pacing_rate 50607840bps delivery_rate 96528920bps delivered:44361 busy:37837ms retrans:0/61 rcv_space:14600 rcv_ssthresh:72836 minrtt:0.055
ESTAB 0      0          10.0.2.15:22        10.0.2.2:54471 users:(("sshd",pid=8569,fd=4),("sshd",pid=8511,fd=4)) timer:(keepalive,2min26sec,0)
	 cubic rto:202 rtt:1.728/0.752 ato:200 mss:1460 pmtu:1500 rcvmss:1460 advmss:1460 cwnd:10 bytes_sent:28650 bytes_acked:28650 bytes_received:9010 segs_out:246 segs_in:413 data_segs_out:242 data_segs_in:182 send 67592593bps lastsnd:1632999 lastrcv:1633026 lastack:1632999 pacing_rate 135165624bps delivery_rate 243333328bps delivered:243 app_limited busy:456ms rcv_space:14600 rcv_ssthresh:72836 minrtt:0.048
ESTAB 0      0          127.0.0.1:19100    127.0.0.1:45120 users:(("python3",pid=34793,fd=4))
	 ts sack cubic wscale:7,7 rto:238 rtt:37.22/18.61 ato:51 mss:32768 pmtu:65535 rcvmss:65483 advmss:65483 cwnd:10 bytes_received:24379392 segs_out:390 segs_in:458 data_segs_in:450 send 70430951bps lastsnd:4646 lastrcv:580 lastack:580 pacing_rate 140861896bps delivered:1 app_limited rcv_rtt:38.859 rcv_space:1900809 rcv_ssthresh:6193152 minrtt:37.22
ESTAB 0      1448       10.0.2.15:40000      10.9.9.9:443 users:(("curl",pid=700,fd=3)) timer:(on,1.6sec,4)
	 cubic rto:3200 backoff:4 rtt:80/20 mss:1448 cwnd:1 ssthresh:2 bytes_sent:4344 bytes_retrans:2896 data_segs_out:3 lost:1 retrans:1/9 lastsnd:100 lastack:9000 minrtt:75
ESTAB 0      0          10.0.2.15:40010   203.0.113.5:5432 users:(("app",pid=42,fd=9))
	 cubic rto:330 rtt:121.5/3.1 mss:1448 cwnd:40 bytes_sent:900000 data_segs_out:700 retrans:0/0 lastsnd:10 lastack:20 minrtt:118.2
ESTAB 0      0          10.0.2.15:40020  198.51.100.7:6379 users:(("app",pid=42,fd=10))
	 cubic rto:270 rtt:62.0/8.0 mss:1448 cwnd:10 bytes_sent:500000 data_segs_out:400 retrans:0/0 lastsnd:10 lastack:20 minrtt:1.9
`

func ssConnBefore() string {
	r := strings.NewReplacer(
		"data_segs_out:434", "data_segs_out:34", "retrans:0/22", "retrans:0/2",
		"data_segs_out:463", "data_segs_out:63", "retrans:0/15", "retrans:0/1",
		"data_segs_out:700", "data_segs_out:300", "data_segs_out:400", "data_segs_out:100",
		"retrans:1/9", "retrans:1/8",
	)
	return r.Replace(ssConnAfter)
}

const ssListen = `LISTEN 0      511          0.0.0.0:80 0.0.0.0:*
LISTEN 0      128          0.0.0.0:22 0.0.0.0:*
LISTEN 0      16         127.0.0.1:19100 0.0.0.0:*
LISTEN 0      4096   127.0.0.53%lo:53 0.0.0.0:*
LISTEN 0      128             [::]:22    [::]:*
`

func runTCPConn(t *testing.T, before, after, in string) (string, *seqRunner) {
	t.Helper()
	sr := &seqRunner{res: []CmdResult{{Stdout: before}, {Stdout: after}, {Stdout: ssListen}}}
	old := waitFn
	waitFn = func(context.Context, time.Duration) error { return nil }
	t.Cleanup(func() { waitFn = old })
	r := NewRegistry(testEnv(t, sr), Options{}).Execute(context.Background(), "tcp_conn", json.RawMessage(in))
	if r.IsError {
		t.Fatal(r.Output)
	}
	return r.Output, sr
}

func TestTCPConn(t *testing.T) {
	out, sr := runTCPConn(t, ssConnBefore(), ssConnAfter, `{"duration":5}`)
	if len(sr.calls) != 3 || strings.Join(sr.calls[0].Args, " ") != "-tinop" || strings.Join(sr.calls[2].Args, " ") != "-tlnH" {
		t.Errorf("calls: %+v", sr.calls)
	}
	wantAll(t, out,
		"7 established connections",
		"1 server-side ends of connections between two local sockets are not listed separately",
		// 34 retrans over 800 segments on the netem'd loopback path.
		"[warn] 127.0.0.1:19100: 4.2% of data segments retransmitted during the window (34/800, 2 conns, python3(pid 34793))",
		"[warn] 127.0.0.1:19100: loopback RTT 40.0 ms (p50; minrtt 30.5 ms). Loopback should be well under 0.1 ms; srtt close to minrtt means every packet gets the same added delay: typically netem delay on lo.",
		"[warn] 10.9.9.9:443: 1 connection(s) in retransmission timeout right now",
		"[info] 203.0.113.5:5432: high but stable RTT 121.5 ms (minrtt 118.2 ms): path propagation delay",
		"[info] 198.51.100.7:6379: RTT inflated, p50 srtt 62.0 ms vs base (minrtt) 1.9 ms: +60.1 ms of queueing",
		"10.0.2.2 -> :22",
		"## Connections with retransmits or timeouts",
		"10.0.2.15:40000 10.9.9.9:443",
	)
	// The idle ssh connection (lastack 27 min ago) must not count as active.
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "10.0.2.2 -> :22") && !strings.Contains(strings.Join(strings.Fields(line), " "), "10.0.2.2 -> :22 2 1 ") {
			t.Errorf("ssh group should have 2 conns, 1 active: %q", line)
		}
	}
	if strings.Contains(out, "127.0.0.1 -> :19100") {
		t.Error("server side of a loopback connection must be folded into the client side")
	}
	sig := out[strings.Index(out, "## Signals"):strings.Index(out, "## Per peer")]
	if strings.LastIndex(sig, "[warn]") > strings.Index(sig, "[info]") {
		t.Errorf("warnings must come first:\n%s", sig)
	}
	if strings.Contains(out, "10.0.2.2 -> :22: ") {
		t.Error("ssh with low RTT and no window retransmits must not raise a signal")
	}
	// Retransmitting peers come first in the table.
	tbl := out[strings.Index(out, "## Per peer"):]
	if strings.Index(tbl, "127.0.0.1:19100") > strings.Index(tbl, "203.0.113.5:5432") {
		t.Errorf("table order:\n%s", tbl)
	}
}

func TestTCPConnPIDAndHealthy(t *testing.T) {
	out, _ := runTCPConn(t, ssConnBefore(), ssConnAfter, `{"duration":5,"pid":42}`)
	wantAll(t, out, "(only connections of pid 42)", "2 established connections", "203.0.113.5:5432")
	if strings.Contains(out, "127.0.0.1") {
		t.Error("pid filter leaked other connections")
	}

	healthy := `State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
ESTAB 0 0 10.0.2.15:22 10.0.2.2:63437 users:(("sshd",pid=5207,fd=4))
	 cubic rto:206 rtt:0.5/0.2 cwnd:10 data_segs_out:100 retrans:0/0 lastack:10 minrtt:0.05
`
	out, _ = runTCPConn(t, healthy, healthy, `{"duration":5}`)
	wantAll(t, out, "[ok] no peer with retransmissions, RTO backoff, or inflated RTT")

	out, _ = runTCPConn(t, "State Recv-Q\n", "State Recv-Q\n", `{"duration":5}`)
	wantAll(t, out, "[info] no established TCP connections.")
}

func TestTCPConnLoopbackQueueing(t *testing.T) {
	// From the VM: tbf 50mbit on lo with a bulk sender.
	c := `State x
ESTAB 0 0 127.0.0.1:51600 127.0.0.1:19102 users:(("python3",pid=35812,fd=3))
	 rtt:41.8/0.41 minrtt:0.04 lastack:3 data_segs_out:479 retrans:0/0
`
	out, _ := runTCPConn(t, c, c, `{"duration":5}`)
	wantAll(t, out, "loopback RTT 41.8 ms (p50; minrtt 0.04 ms)", "packets wait in a queue: a shaping qdisc on lo (tbf/htb)")
}

func TestTCPConnSpurious(t *testing.T) {
	mk := func(segs, rtx, dsack int) string {
		return "State x\nESTAB 0 0 10.0.0.1:5000 10.0.0.2:80 users:((\"a\",pid=1,fd=3))\n\t rtt:1/0.2 minrtt:0.9 lastack:5 data_segs_out:" +
			itoaT(segs) + " retrans:0/" + itoaT(rtx) + " dsack_dups:" + itoaT(dsack) + "\n"
	}
	out, _ := runTCPConn(t, mk(0, 0, 0), mk(1000, 30, 20), `{"duration":5}`)
	wantAll(t, out, "3.0% of data segments retransmitted", "20 of them were spurious (DSACK")
}

func itoaT(n int) string { return strconv.Itoa(n) }

func TestSplitHostPort(t *testing.T) {
	for in, want := range map[string]string{
		"127.0.0.1:80": "127.0.0.1 80", "[::1]:22": "::1 22", "[::ffff:10.0.0.1]:443": "10.0.0.1 443", "127.0.0.53%lo:53": "127.0.0.53 53",
	} {
		h, p := splitHostPort(in)
		if h+" "+p != want {
			t.Errorf("%s -> %s %s", in, h, p)
		}
	}
}
