package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const snmpTmpl = `Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams InUnknownProtos InDiscards InDelivers OutRequests OutDiscards OutNoRoutes ReasmTimeout ReasmReqds ReasmOKs ReasmFails FragOKs FragFails FragCreates
Ip: 1 64 %[1]d 0 0 0 0 0 %[1]d %[1]d 0 0 0 0 0 0 0 0 0
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors
Tcp: 1 200 120000 -1 10 20 0 0 5 %[1]d %[2]d %[3]d 0 0 0
Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors
Udp: %[4]d 0 %[5]d %[4]d %[5]d 0 0 0 0
`

const netstatTmpl = `TcpExt: SyncookiesSent PruneCalled RcvPruned OfoPruned ListenOverflows ListenDrops TCPTimeouts TCPFastRetrans TCPSynRetrans TCPBacklogDrop TCPRcvQDrop
TcpExt: 0 0 0 0 %[1]d %[1]d %[2]d %[3]d 0 0 0
IpExt: InNoRoutes InTruncatedPkts
IpExt: 0 0
`

type netFixture struct {
	t   *testing.T
	env *Env
	fr  *fakeRunner
}

func newNetFixture(t *testing.T) *netFixture {
	fr := &fakeRunner{out: map[string]CmdResult{}, byArgs: map[string]CmdResult{}}
	return &netFixture{t: t, env: testEnv(t, fr), fr: fr}
}

func (f *netFixture) write(root, name, data string) {
	p := filepath.Join(root, name)
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// iface writes sysfs statistics; physical interfaces get a device entry.
func (f *netFixture) iface(name string, physical bool, stats map[string]int64) {
	base := filepath.Join("class", "net", name)
	if physical {
		_ = os.MkdirAll(filepath.Join(f.env.SysRoot, base, "device"), 0o755)
	}
	for k, v := range stats {
		f.write(f.env.SysRoot, filepath.Join(base, "statistics", k), fmt.Sprintf("%d\n", v))
	}
}

// proto writes snmp/netstat: packets, tcp out, tcp retrans, udp in, udp rcvbuf errs,
// listen overflows, RTO timeouts, fast retrans.
func (f *netFixture) proto(pkts, out, retrans, udpIn, udpErr, listen, rto, fast int64) {
	f.write(f.env.ProcRoot, "net/snmp", fmt.Sprintf(snmpTmpl, pkts, out, retrans, udpIn, udpErr))
	f.write(f.env.ProcRoot, "net/netstat", fmt.Sprintf(netstatTmpl, listen, rto, fast))
}

func (f *netFixture) softnet(rows ...[3]int64) {
	var b strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&b, "%08x %08x %08x 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000\n", r[0], r[1], r[2])
	}
	f.write(f.env.ProcRoot, "net/softnet_stat", b.String())
}

// run executes net_drops; between is called while "waiting" to advance counters.
func (f *netFixture) run(between func()) string {
	old := waitFn
	var waited time.Duration
	waitFn = func(_ context.Context, d time.Duration) error {
		if waited == 0 {
			between() // all counter changes land in the first second
		}
		waited += d
		return nil
	}
	f.t.Cleanup(func() { waitFn = old })
	r := NewRegistry(f.env, Options{}).Execute(context.Background(), "net_drops", json.RawMessage(`{"duration":5}`))
	if r.IsError {
		f.t.Fatal(r.Output)
	}
	if waited != 5*time.Second {
		f.t.Errorf("waited %v in total", waited)
	}
	return r.Output
}

func wantAll(t *testing.T, out string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(squash(out), squash(w)) {
			t.Errorf("missing %q in:\n%s", w, out)
		}
	}
}

func TestNetDropsHealthy(t *testing.T) {
	f := newNetFixture(t)
	f.iface("eth0", true, map[string]int64{"rx_packets": 1000, "tx_packets": 1000})
	f.iface("veth1a2b", false, map[string]int64{"rx_packets": 10})
	f.proto(1000, 1000, 0, 0, 0, 0, 0, 0)
	f.softnet([3]int64{100, 0, 0}, [3]int64{100, 0, 0})
	f.fr.byArgs["ethtool -S eth0"] = CmdResult{Stdout: "NIC statistics:\n     rx_packets: 1000\n     rx_queue_0_drops: 0\n"}
	f.fr.byArgs["ethtool -g eth0"] = CmdResult{Stdout: "Ring parameters for eth0:\nPre-set maximums:\nRX:\t\t4096\nTX:\t\t4096\nCurrent hardware settings:\nRX:\t\t256\nTX:\t\t256\n"}
	f.write(f.env.ProcRoot, "sys/net/netfilter/nf_conntrack_count", "100\n")
	f.write(f.env.ProcRoot, "sys/net/netfilter/nf_conntrack_max", "65536\n")

	out := f.run(func() {
		f.iface("eth0", true, map[string]int64{"rx_packets": 6000, "tx_packets": 3500})
		f.proto(6000, 6000, 0, 0, 0, 0, 0, 0)
		f.softnet([3]int64{3100, 0, 0}, [3]int64{2100, 0, 0})
	})
	wantAll(t, out,
		"[ok] no packet drops or errors",
		"eth0 1000.0 500.0 0.0 0.0 0.0 0.0",
		"RX ring 256 / max 4096",
		"(1 other virtual interfaces without drops/errors omitted",
		"eth0: 2 driver counters, none of the drop/error counters is non-zero",
		"processed 1000.0",
		"TCP: out 1000.0 seg/s, retrans 0.0 seg/s = 0.00%",
		"conntrack table: entries 100 / max 65536",
	)
	if strings.Contains(out, "[warn]") || strings.Contains(out, "veth1a2b") || strings.Contains(out, "UDP sockets") {
		t.Errorf("healthy host must not warn or list idle veths:\n%s", out)
	}
}

func TestNetDropsAllLayers(t *testing.T) {
	f := newNetFixture(t)
	f.iface("eth0", true, map[string]int64{"rx_packets": 0, "rx_missed_errors": 0, "rx_crc_errors": 7, "rx_dropped": 0})
	f.iface("veth9", false, map[string]int64{"tx_dropped": 0})
	f.proto(0, 0, 0, 0, 0, 0, 0, 0)
	f.softnet([3]int64{0, 0, 0}, [3]int64{0, 0, 0})
	f.fr.byArgs["ethtool -S eth0"] = CmdResult{Stdout: "NIC statistics:\n     rx_queue_0_drops: 0\n     rx_no_buffer_count: 0\n     tx_packets: 5\n"}
	f.fr.byArgs["ss -uanpm"] = CmdResult{Stdout: "State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess\n" +
		"UNCONN 0      0          0.0.0.0:68         0.0.0.0:*    users:((\"dhclient\",pid=700,fd=6))\n" +
		"\t skmem:(r0,rb212992,t0,tb212992,f0,w0,o0,bl0,d0)\n" +
		"UNCONN 8960   0        127.0.0.1:19090      0.0.0.0:*    users:((\"collector\",pid=12625,fd=3))\n" +
		"\t skmem:(r8960,rb8192,t0,tb212992,f3328,w0,o0,bl0,d9011934)\n"}
	f.write(f.env.ProcRoot, "sys/net/netfilter/nf_conntrack_count", "62000\n")
	f.write(f.env.ProcRoot, "sys/net/netfilter/nf_conntrack_max", "65536\n")

	out := f.run(func() {
		f.iface("eth0", true, map[string]int64{"rx_packets": 500000, "rx_missed_errors": 2500, "rx_crc_errors": 7, "rx_dropped": 2500})
		f.iface("veth9", false, map[string]int64{"tx_dropped": 50})
		// 5s: 100k seg/s out, 3k/s retrans (3%), RTO dominated; UDP 200/s rcvbuf errs; 20/s listen overflows.
		f.proto(500000, 500000, 15000, 50000, 1000, 100, 2000, 500)
		f.softnet([3]int64{250000, 500, 2000}, [3]int64{250000, 0, 0})
		f.fr.byArgs["ethtool -S eth0"] = CmdResult{Stdout: "NIC statistics:\n     rx_queue_0_drops: 1500\n     rx_no_buffer_count: 1000\n     tx_packets: 5\n"}
	})
	wantAll(t, out,
		"[warn] eth0: RX ring/FIFO overflow 500.0/s (rx_missed_errors)",
		"[warn] eth0: rx_dropped 500.0/s (0.50% of received)",
		"[warn] eth0: driver reports RX drops 500.0/s (rx_queue_0_drops, rx_no_buffer_count)",
		"[warn] veth9: TX drops/errors 10.0/s",
		"[warn] softnet backlog drops 100.0/s (cpu0 100.0/s)",
		"[warn] softnet time_squeeze 400.0/s",
		"[warn] TCP retransmission rate 3.00% (3000.0 seg/s), dominated by RTO timeouts (400.0/s)",
		"[warn] listen queue drops 40.0/s (ListenOverflows 20.0/s, ListenDrops 20.0/s)",
		"[warn] UDP receive buffer overflow 200.0/s",
		"[warn] conntrack table 95% full (62000/65536)",
		"since boot: rx_crc_errors=7 rx_dropped=2500 rx_missed_errors=2500",
		"rx_queue_0_drops 300.0 1500",
		"Udp.RcvbufErrors 200.0 1000 UDP socket receive buffer full",
		"## UDP sockets with drops",
		"127.0.0.1:19090 8960 8192 9011934 collector(pid 12625)",
	)
	if strings.Contains(out, "dhclient") {
		t.Errorf("sockets without drops must not be listed:\n%s", out)
	}
	if strings.Contains(out, "[ok]") {
		t.Errorf("unexpected [ok]:\n%s", out)
	}
	// CRC errors happened only before the window: no physical-layer warning.
	if strings.Contains(out, "physical-layer") {
		t.Errorf("CRC errors are since-boot only:\n%s", out)
	}
	// Signals come before the detail sections, so truncation keeps them.
	if strings.Index(out, "## Signals") > strings.Index(out, "## Interfaces") {
		t.Errorf("signals must come first:\n%s", out)
	}
}

func TestNetDropsBootOnlyAndMissingTools(t *testing.T) {
	f := newNetFixture(t)
	stats := map[string]int64{"rx_packets": 100, "rx_crc_errors": 3}
	f.iface("eth0", true, stats)
	f.proto(100, 1000, 50, 0, 9, 4, 0, 0) // 5% retrans since boot, rcvbuf + listen overflows in the past
	f.fr.err = fmt.Errorf(`ethtool: not found in PATH`)

	out := f.run(func() {})
	wantAll(t, out,
		"[ok] no packet drops or errors",
		"[info] drops seen since boot but not in this window",
		"eth0(rx_crc_errors=3)",
		"TCP retrans 5.00% since boot",
		"TcpExt.ListenOverflows=4",
		"Udp.RcvbufErrors=9",
		"eth0: ethtool -S failed: ethtool: not found in PATH",
		"(/proc/net/softnet_stat unavailable)",
	)
	// ethtool and tc failed once: no retry for the second snapshot or the ring query.
	n := 0
	for _, c := range f.fr.calls {
		if c.Names[0] == "ethtool" {
			n++
		}
	}
	// one each: ethtool, tc, iptables-save, ip6tables-save, nft, conntrack, ip neigh
	if n != 1 || len(f.fr.calls) != 7 {
		t.Errorf("ethtool called %d times (want 1), %d calls in total (want 7)", n, len(f.fr.calls))
	}
}

func TestParseSNMPAndSoftnet(t *testing.T) {
	m := parseSNMP(fmt.Sprintf(snmpTmpl, 1, 2, 3, 4, 5))
	if m["Tcp.RetransSegs"] != 3 || m["Udp.RcvbufErrors"] != 5 || m["Tcp.MaxConn"] != -1 {
		t.Fatalf("parseSNMP: %v", m)
	}
	rows := parseSoftnet("0000ffff 00000010 00000002 0 0\n")
	if len(rows) != 1 || rows[0] != [3]int64{65535, 16, 2} {
		t.Fatalf("parseSoftnet: %v", rows)
	}
	if listIfaces(t.TempDir()) != nil {
		t.Fatal("no class/net should give no interfaces")
	}
}

func TestIfaceNameValidation(t *testing.T) {
	for _, ok := range []string{"eth0", "ens5", "bond0.100", "veth1a2b@if3", "wlp2s0"} {
		if !ifaceName.MatchString(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"-S", "", "a b", "eth0;rm", strings.Repeat("x", 40)} {
		if ifaceName.MatchString(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestNetDropsSynRetransDominates(t *testing.T) {
	before := netSnap{snmp: map[string]int64{"Tcp.OutSegs": 0, "Tcp.RetransSegs": 0, "TcpExt.TCPSynRetrans": 0, "TcpExt.TCPTimeouts": 0}}
	after := netSnap{snmp: map[string]int64{"Tcp.OutSegs": 1000, "Tcp.RetransSegs": 600, "TcpExt.TCPSynRetrans": 580, "TcpExt.TCPTimeouts": 600}}
	out := renderNetDrops(nil, before, after, 5, nil, nil, nil, "", nil, "", nil, 0)
	wantAll(t, out, "TCP retransmission rate 60.00% (120.0 seg/s), mostly SYN retransmits (116.0/s): connection setup is failing")
}

func tcOut(netemDrop, tbfDrop, tbfOver, codelDrop, fifoBootDrop int64) string {
	return fmt.Sprintf(`qdisc noqueue 0: dev lo root refcnt 2 
 Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0) 
 backlog 0b 0p requeues 0
qdisc noqueue 0: dev veth1 root refcnt 2 
 Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0) 
 backlog 0b 0p requeues 0
qdisc netem 8001: dev lo2 root refcnt 2 limit 1000 delay 20ms loss 5%%
 Sent 100000 bytes 1000 pkt (dropped %d, overlimits 0 requeues 0) 
 backlog 0b 0p requeues 0
qdisc tbf 8002: dev eth1 root refcnt 2 rate 1Mbit burst 4Kb lat 50ms 
 Sent 200000 bytes 2000 pkt (dropped %d, overlimits %d requeues 0) 
 backlog 3028b 2p requeues 0
qdisc mq 0: dev eth0 root 
 Sent 900000 bytes 9000 pkt (dropped %d, overlimits 0 requeues 3) 
 backlog 0b 0p requeues 3
qdisc fq_codel 0: dev eth0 parent :1 limit 10240p flows 1024 quantum 1514 target 5ms interval 100ms memory_limit 32Mb ecn drop_batch 64 
 Sent 900000 bytes 9000 pkt (dropped %d, overlimits 0 requeues 3) 
 backlog 151400b 100p requeues 3
  maxpacket 1514 drop_overlimit 0 new_flow_count 10 ecn_mark 0
  new_flows_len 0 old_flows_len 1
qdisc pfifo_fast 0: dev eth2 root refcnt 2 bands 3 priomap 1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1
 Sent 10 bytes 1 pkt (dropped %d, overlimits 0 requeues 0) 
 backlog 0b 0p requeues 0
`, netemDrop, tbfDrop, tbfOver, codelDrop, codelDrop, fifoBootDrop)
}

func TestParseQdiscs(t *testing.T) {
	qs := parseQdiscs(tcOut(1, 2, 3, 4, 5))
	if len(qs) != 7 {
		t.Fatalf("got %d qdiscs: %+v", len(qs), qs)
	}
	n := qs[2]
	if n.kind != "netem" || n.dev != "lo2" || n.parent != "root" || n.params != "limit 1000 delay 20ms loss 5%" || n.dropped != 1 || n.sent != 1000 {
		t.Errorf("netem: %+v", n)
	}
	c := qs[5]
	if c.kind != "fq_codel" || c.parent != ":1" || c.backlog != "151400b 100p" || c.backlogPkts != 100 || c.requeues != 3 {
		t.Errorf("fq_codel: %+v", c)
	}
}

func TestNetDropsQdiscs(t *testing.T) {
	f := newNetFixture(t)
	f.proto(0, 0, 0, 0, 0, 0, 0, 0)
	f.fr.out["tc"] = CmdResult{Stdout: tcOut(0, 0, 0, 0, 7)}
	out := f.run(func() {
		// 5s: netem 50/s, tbf 20/s drops 40/s overlimits, fq_codel 10/s.
		f.fr.out["tc"] = CmdResult{Stdout: tcOut(250, 100, 200, 50, 7)}
	})
	wantAll(t, out,
		"[warn] lo2 qdisc netem (8001:): netem is injecting network impairment (limit 1000 delay 20ms loss 5%), dropping 50.0 pkt/s",
		"tc qdisc del dev lo2 root",
		"[warn] eth1 qdisc tbf (8002:): shaping drops 20.0 pkt/s (overlimits 40.0/s): traffic exceeds the configured rate (rate 1Mbit burst 4Kb lat 50ms)",
		"[warn] eth0 qdisc fq_codel (0:): AQM drops 10.0 pkt/s, backlog 151400b 100p",
		"qdisc eth2/pfifo_fast dropped=7",
		"lo2 netem 8001: root 0.0 50.0 0.0 0.0 0b 0p 250",
		"(2 noqueue qdiscs omitted)",
	)
	// mq aggregates its children: no duplicate signal.
	if strings.Contains(out, "qdisc mq") {
		t.Errorf("mq must not raise its own signal:\n%s", out)
	}
}

func TestNetDropsQdiscIdleNetemStillWarns(t *testing.T) {
	f := newNetFixture(t)
	f.fr.out["tc"] = CmdResult{Stdout: tcOut(0, 0, 0, 0, 0)}
	out := f.run(func() {})
	wantAll(t, out, "[warn] lo2 qdisc netem (8001:): netem is injecting network impairment")
}

func iptSave(dropHits, policyHits, rejectHits int64) string {
	return fmt.Sprintf(`# Generated by iptables-save v1.8.7 on Fri Dec  5 10:00:00 2026
*filter
:INPUT ACCEPT [1000:60000]
:FORWARD DROP [%d:0]
:OUTPUT ACCEPT [900:50000]
[%d:%d] -A INPUT -p udp -m udp --dport 19099 -j DROP
[0:0] -A INPUT -s 10.9.9.9/32 -j DROP
[%d:0] -A INPUT -p tcp -m tcp --dport 8080 -j REJECT --reject-with icmp-port-unreachable
[50:3000] -A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
COMMIT
`, policyHits, dropHits, dropHits*100, rejectHits)
}

const nftRuleset = `table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy accept;
		meta l4proto udp udp dport 19099 counter packets 999 bytes 1 drop
	}
}
table inet firewalld {
	chain filter_INPUT {
		type filter hook input priority filter + 10; policy accept;
		ct state invalid counter packets %d bytes 300 drop # handle 7
		reject with icmpx admin-prohibited
	}
}
`

func ctStat(drop, insertFailed int64) string {
	return fmt.Sprintf("entries  clashres found new invalid ignore delete delete_list insert insert_failed drop early_drop icmp_error expect_new expect_create expect_delete search_restart\n"+
		"0000fff0  00000000 00000000 00000010 00000002 00000000 00000000 00000000 00000000 %08x %08x 00000000 00000000 00000000 00000000 00000000 00000000\n"+
		"0000fff0  00000000 00000000 00000010 00000002 00000000 00000000 00000000 00000000 00000000 %08x 00000000 00000000 00000000 00000000 00000000 00000000\n",
		insertFailed, drop, drop)
}

func TestParseFirewall(t *testing.T) {
	rules, any := parseIptablesSave("iptables", iptSave(10, 3, 4))
	if !any || len(rules) != 4 {
		t.Fatalf("rules: %+v", rules)
	}
	if rules[0].verb != "policy DROP" || rules[0].chain != "FORWARD" || rules[0].pkts != 3 {
		t.Errorf("policy: %+v", rules[0])
	}
	if rules[1].rule != "-A INPUT -p udp -m udp --dport 19099 -j DROP" || rules[1].pkts != 10 || rules[3].verb != "REJECT" {
		t.Errorf("rules: %+v", rules)
	}

	nft, uncounted := parseNftRuleset(fmt.Sprintf(nftRuleset, 5), true)
	if len(nft) != 1 || uncounted != 1 {
		t.Fatalf("nft (compat skipped): %+v uncounted=%d", nft, uncounted)
	}
	if nft[0].table != "inet firewalld" || nft[0].chain != "filter_INPUT" || nft[0].pkts != 5 || nft[0].rule != "ct state invalid counter drop" {
		t.Errorf("nft rule: %+v", nft[0])
	}
	if all, _ := parseNftRuleset(fmt.Sprintf(nftRuleset, 5), false); len(all) != 2 {
		t.Errorf("without iptables rules the ip filter table must be read: %+v", all)
	}

	ct := parseConntrackProcStat(ctStat(3, 2))
	if ct["entries"] != 0xfff0 || ct["drop"] != 6 || ct["insert_failed"] != 2 || ct["new"] != 32 {
		t.Errorf("proc stat: %v", ct)
	}
	cs := parseConntrackS("cpu=0 found=0 invalid=5 insert=0 insert_failed=1 drop=2 early_drop=0 error=0 search_restart=0\ncpu=1 found=0 invalid=1 insert=0 insert_failed=0 drop=3 early_drop=0 error=0 search_restart=0\n")
	if cs["drop"] != 5 || cs["invalid"] != 6 || cs["insert_failed"] != 1 {
		t.Errorf("conntrack -S: %v", cs)
	}
}

func TestNetDropsFirewallAndConntrack(t *testing.T) {
	f := newNetFixture(t)
	f.proto(0, 0, 0, 0, 0, 0, 0, 0)
	f.fr.byArgs["iptables-save -c"] = CmdResult{Stdout: iptSave(10, 0, 7)}
	f.fr.byArgs["ip6tables-save -c"] = CmdResult{Stdout: "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n"}
	f.fr.byArgs["nft list ruleset"] = CmdResult{Stdout: fmt.Sprintf(nftRuleset, 5)}
	f.write(f.env.ProcRoot, "net/stat/nf_conntrack", ctStat(0, 0))
	f.write(f.env.ProcRoot, "sys/net/netfilter/nf_conntrack_count", "65536\n")
	f.write(f.env.ProcRoot, "sys/net/netfilter/nf_conntrack_max", "65536\n")

	out := f.run(func() {
		// 5s: DROP rule 100/s, FORWARD policy 20/s, conntrack drop 2x25 = 50 -> 10/s, insert_failed 5 -> 1/s.
		f.fr.byArgs["iptables-save -c"] = CmdResult{Stdout: iptSave(510, 100, 7)}
		f.write(f.env.ProcRoot, "net/stat/nf_conntrack", ctStat(25, 5))
	})
	wantAll(t, out,
		"[warn] conntrack dropped 10.0 flows/s (drop 10.0/s, early_drop 0.0/s): the conntrack table is full",
		"[warn] conntrack insert_failed 1.0/s",
		"[warn] firewall rules are dropping/rejecting 120.0 pkt/s. Top: iptables filter/INPUT 100.0/s: -A INPUT -p udp -m udp --dport 19099 -j DROP; iptables filter/FORWARD 20.0/s: policy DROP",
		"[warn] conntrack table 100% full",
		"conntrack table: entries 65536 / max 65536",
		"drop 10.0 50",
		"iptables filter/INPUT 100.0 510 -A INPUT -p udp -m udp --dport 19099 -j DROP",
		"nft inet firewalld/filter_INPUT 0.0 5 ct state invalid counter drop",
		"(1 DROP/REJECT rules without hits omitted)",
		"(1 nft drop/reject rules have no counter statement",
	)
	// The REJECT rule's hits are old; ip filter (iptables-nft compat) is not double counted.
	if strings.Contains(out, "999") {
		t.Errorf("iptables-nft compat table counted twice:\n%s", out)
	}
}

func TestNetDropsFirewallNeedsRoot(t *testing.T) {
	f := newNetFixture(t)
	f.fr.byArgs["iptables-save -c"] = CmdResult{ExitCode: 1, Stderr: "iptables-save v1.8.7 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)"}
	out := f.run(func() {})
	wantAll(t, out, "iptables-save failed: iptables-save v1.8.7 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root) (reading firewall counters needs root)")
}

// runEach executes net_drops for dur seconds; each(i) runs before second i ends.
func (f *netFixture) runEach(dur int, each func(i int)) string {
	old := waitFn
	i := 0
	waitFn = func(_ context.Context, d time.Duration) error {
		if d != time.Second {
			f.t.Errorf("timeline must wait 1s at a time, got %v", d)
		}
		each(i)
		i++
		return nil
	}
	f.t.Cleanup(func() { waitFn = old })
	r := NewRegistry(f.env, Options{}).Execute(context.Background(), "net_drops", json.RawMessage(fmt.Sprintf(`{"duration":%d}`, dur)))
	if r.IsError {
		f.t.Fatal(r.Output)
	}
	if i != dur {
		f.t.Errorf("sampled %d seconds, want %d", i, dur)
	}
	return r.Output
}

func TestNetDropsTimelineBursty(t *testing.T) {
	f := newNetFixture(t)
	f.iface("eth0", true, map[string]int64{"rx_packets": 0, "rx_missed_errors": 0})
	f.proto(0, 0, 0, 0, 0, 0, 0, 0)
	f.write(f.env.ProcRoot, "uptime", "26220.5 100.0\n")
	var udp, missed int64
	out := f.runEach(60, func(i int) {
		switch i {
		case 7: // a burst of UDP buffer drops
			udp += 4000
		case 41: // a short ring overflow
			missed += 30
		}
		f.proto(0, 0, 0, 0, udp, 0, 0, 0)
		f.iface("eth0", true, map[string]int64{"rx_packets": 0, "rx_missed_errors": missed})
	})
	wantAll(t, out,
		"## Drop timeline",
		"1-second samples of /proc and /sys drop counters over 60 s",
		"nic NIC drops/errors 1/60 30 30",
		"udp UDP receive/send buffer drops 1/60 4000 4000",
		"Pattern: drops in 2 of 60 seconds (bursty).",
		"Seconds with drops (local time):",
		"[info] drops are bursty: 2 of 60 seconds had drops, peak at",
		"udp=4000",
		"nic=30",
		"[warn] UDP receive buffer overflow", // window totals still raise the layer signals
	)
	if strings.Contains(out, "conntrack statistics (summed") {
		t.Errorf("empty conntrack statistics must not print a table:\n%s", out)
	}
	if strings.Index(out, "## Drop timeline") > strings.Index(out, "## Interfaces") {
		t.Errorf("timeline must come right after the signals:\n%s", out)
	}
}

func TestNetDropsTimelineContinuousAndQuiet(t *testing.T) {
	f := newNetFixture(t)
	f.proto(0, 0, 0, 0, 0, 0, 0, 0)
	var ov int64
	out := f.runEach(10, func(i int) {
		ov += 5
		f.proto(0, 0, 0, 0, 0, ov, 0, 0)
	})
	wantAll(t, out, "listen TCP listen queue drops 10/10 5 50", "Pattern: drops in 10 of 10 seconds (continuous).")
	if strings.Contains(out, "bursty") {
		t.Errorf("continuous drops must not be called bursty:\n%s", out)
	}

	q := newNetFixture(t)
	q.proto(0, 0, 0, 0, 3, 0, 0, 0) // only since-boot UDP drops
	q.write(q.env.ProcRoot, "uptime", "200000 1\n")
	out = q.runEach(3, func(int) {})
	wantAll(t, out,
		"(no drop counter moved in any second)",
		"drops seen since boot (host up 2d7h) but not in this window",
		"Rerun net_drops with a longer duration (30-120 s)",
	)
}

func TestLongWindowLimit(t *testing.T) {
	env := testEnv(t, &fakeRunner{})
	r := NewRegistry(env, Options{})
	nd, _ := r.Lookup("net_drops")
	vm, _ := r.Lookup("vmstat")
	if _, err := r.validate(nd, json.RawMessage(`{"duration":120}`)); err != nil {
		t.Errorf("net_drops 120s: %v", err)
	}
	if _, err := r.validate(nd, json.RawMessage(`{"duration":121}`)); err == nil {
		t.Error("net_drops 121s accepted")
	}
	if _, err := r.validate(vm, json.RawMessage(`{"duration":31}`)); err == nil {
		t.Error("vmstat 31s accepted")
	}
	props, _ := r.Schema(nd)
	d := props["duration"].(map[string]any)
	if d["maximum"] != 120 || !strings.Contains(d["description"].(string), "use 30-120 when the problem is intermittent") {
		t.Errorf("schema: %v", d)
	}
	// -max-duration above the long limit wins.
	env.MaxDuration = 200
	if _, err := r.validate(nd, json.RawMessage(`{"duration":200}`)); err != nil {
		t.Errorf("max-duration 200: %v", err)
	}
}

// Healthy TCP traffic (OutSegs growing every second) must not count as drop
// seconds: lightCounters also returns outsegs for perfdiag watch. With one
// real burst the pattern must stay "bursty", not "continuous".
func TestNetDropsTimelineTrafficIsNotDrops(t *testing.T) {
	f := newNetFixture(t)
	f.proto(0, 0, 0, 0, 0, 0, 0, 0)
	var pkts, out, udp int64
	got := f.runEach(20, func(i int) {
		pkts += 1000
		out += 1000
		if i == 5 {
			udp += 300
		}
		f.proto(pkts, out, 0, 0, udp, 0, 0, 0)
	})
	wantAll(t, got, "Pattern: drops in 1 of 20 seconds (bursty).")
	if strings.Contains(got, "outsegs") {
		t.Errorf("outsegs shown as a drop category:\n%s", got)
	}
	if c := NetDropCounters(f.env); c["outsegs"] != out {
		t.Errorf("NetDropCounters outsegs = %d, want %d", c["outsegs"], out)
	}
}
