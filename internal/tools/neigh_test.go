package tools

import (
	"context"
	"strings"
	"testing"
)

const arpHdr = "entries  allocs   destroys hash_grows lookups  hits     res_failed rcv_probes_mcast rcv_probes_ucast periodic_gc_runs forced_gc_runs unresolved_discards table_fulls\n"

// Two CPUs; entries (3) is table-wide and repeated on every row.
func arpCache(failed0, failed1, disc0, disc1 string) string {
	return arpHdr +
		"00000003 00000001 00000000 00000000   000000ee 000000ed " + failed0 + "   00000000         00000000         000006cb         00000000       " + disc0 + "            00000000\n" +
		"00000003 00000001 00000000 00000000   00000000 00000000 " + failed1 + "   00000000         00000000         00000938         00000000       " + disc1 + "            00000000\n"
}

func TestReadNeighStat(t *testing.T) {
	env := testEnv(t, &fakeRunner{})
	writeFile(t, env.ProcRoot, "net/stat/arp_cache", arpCache("00000036", "00000027", "00000d52", "00000990"))
	s := readNeighStat(env.ProcRoot, "arp_cache")
	if s["entries"] != 3 || s["res_failed"] != 0x36+0x27 || s["unresolved_discards"] != 0xd52+0x990 {
		t.Fatalf("got %v", s)
	}
}

func TestNeighAnalysisUnresolved(t *testing.T) {
	fr := &fakeRunner{byArgs: map[string]CmdResult{"ip neigh show": {Stdout: "10.0.2.2 dev enp0s8 lladdr 52:54:00:12:35:00 REACHABLE\n10.0.2.250 dev enp0s8  FAILED\n10.0.2.249 dev enp0s8  INCOMPLETE\nfe80::2 dev enp0s8 lladdr 52:54:00:12:35:00 router STALE\n"}}}
	env := testEnv(t, fr)
	writeFile(t, env.ProcRoot, "net/stat/arp_cache", arpCache("00000010", "00000010", "00000100", "00000100"))
	writeFile(t, env.ProcRoot, "net/route", "Iface\tDestination\tGateway \tFlags\nenp0s8\t00000000\t0202000A\t0003\n")
	writeFile(t, env.ProcRoot, "sys/net/ipv4/neigh/default/gc_thresh3", "1024\n")
	before := takeNeighSnap(env.ProcRoot)
	writeFile(t, env.ProcRoot, "net/stat/arp_cache", arpCache("00000012", "00000011", "00000140", "00000143"))
	after := takeNeighSnap(env.ProcRoot)
	out := neighAnalysis(context.Background(), env, before, after, 10)
	for _, want := range []string{
		"IPv4 ARP  entries 3; in the window: failed resolutions 3 (0.30/s), packets discarded unresolved 131 (13.1/s), table full 0",
		"  10.0.2.250 dev enp0s8 FAILED\n",
		"  10.0.2.249 dev enp0s8 INCOMPLETE\n",
		"[warn] IPv4 ARP: 3 resolutions failed and 131 packets were discarded while waiting for one in 10s",
		"NEIGH_FAILED / NEIGH_QUEUEFULL",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "DEFAULT GATEWAY") || strings.Contains(out, "gc_thresh3 1024 (") {
		t.Errorf("gateway 10.0.2.2 resolves and the table is small:\n%s", out)
	}
}

func TestNeighAnalysisGatewayAndQuiet(t *testing.T) {
	fr := &fakeRunner{byArgs: map[string]CmdResult{"ip neigh show": {Stdout: "10.0.2.2 dev enp0s8  INCOMPLETE\n"}}}
	env := testEnv(t, fr)
	writeFile(t, env.ProcRoot, "net/route", "Iface\tDestination\tGateway \tFlags\nenp0s8\t00000000\t0202000A\t0003\n")
	same := arpCache("00000010", "00000010", "00000100", "00000100")
	writeFile(t, env.ProcRoot, "net/stat/arp_cache", same)
	s := takeNeighSnap(env.ProcRoot)
	out := neighAnalysis(context.Background(), env, s, s, 10)
	if !strings.Contains(out, "10.0.2.2 dev enp0s8 INCOMPLETE  <- the DEFAULT GATEWAY") {
		t.Errorf("gateway not marked:\n%s", out)
	}
	if strings.Contains(out, "[warn]") {
		t.Errorf("no failures in the window: no warning expected:\n%s", out)
	}
	env2 := testEnv(t, &fakeRunner{byArgs: map[string]CmdResult{"ip neigh show": {Stdout: "10.0.2.2 dev enp0s8 lladdr 52:54:00:12:35:00 REACHABLE\n"}}})
	writeFile(t, env2.ProcRoot, "net/stat/arp_cache", same)
	s2 := takeNeighSnap(env2.ProcRoot)
	if out := neighAnalysis(context.Background(), env2, s2, s2, 10); !strings.Contains(out, "no INCOMPLETE or FAILED neighbour entries") || strings.Contains(out, "[warn]") {
		t.Errorf("healthy table:\n%s", out)
	}
}
