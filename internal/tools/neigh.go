package tools

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Neighbour (ARP/NDP) resolution. A next hop that does not answer makes the
// kernel queue packets for it for ~3 s and then drop them (NEIGH_FAILED,
// NEIGH_QUEUEFULL): nothing leaves the NIC, UDP senders see no error, and
// no CPU, traffic or TCP metric moves. Only these counters and the neighbour
// table show it.

// neighStat is one /proc/net/stat/{arp,ndisc}_cache file: counters summed
// over CPUs (the file is hex, one row per CPU), entries taken from the first
// row (it is a table-wide value repeated on every row).
type neighStat map[string]int64

func readNeighStat(procRoot, name string) neighStat {
	data, err := os.ReadFile(filepath.Join(procRoot, "net", "stat", name))
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 2 {
		return nil
	}
	cols := strings.Fields(lines[0])
	out := neighStat{}
	for i, l := range lines[1:] {
		f := strings.Fields(l)
		for j, c := range cols {
			if j >= len(f) {
				break
			}
			v, err := strconv.ParseInt(f[j], 16, 64)
			if err != nil {
				continue
			}
			if c == "entries" {
				if i == 0 {
					out[c] = v
				}
				continue
			}
			out[c] += v
		}
	}
	return out
}

type neighSnap struct{ arp, ndisc neighStat }

func takeNeighSnap(procRoot string) neighSnap {
	return neighSnap{readNeighStat(procRoot, "arp_cache"), readNeighStat(procRoot, "ndisc_cache")}
}

// neighEntry is one INCOMPLETE or FAILED line of ip neigh show.
type neighEntry struct{ addr, dev, state string }

func parseNeighBad(out string) []neighEntry {
	var es []neighEntry
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		state := f[len(f)-1]
		if state != "INCOMPLETE" && state != "FAILED" {
			continue
		}
		e := neighEntry{addr: f[0], state: state}
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "dev" {
				e.dev = f[i+1]
			}
		}
		es = append(es, e)
	}
	return es
}

// defaultGateways returns the IPv4 default gateways from /proc/net/route.
func defaultGateways(procRoot string) map[string]bool {
	gws := map[string]bool{}
	data, err := os.ReadFile(filepath.Join(procRoot, "net", "route"))
	if err != nil {
		return gws
	}
	for _, l := range strings.Split(string(data), "\n")[1:] {
		f := strings.Fields(l)
		if len(f) < 3 || f[1] != "00000000" {
			continue
		}
		b, err := hex.DecodeString(f[2])
		if err != nil || len(b) != 4 {
			continue
		}
		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, binary.BigEndian.Uint32(b))
		gws[ip.String()] = true
	}
	return gws
}

// neighAnalysis renders neighbour resolution over the window: failed
// resolutions and packets discarded while unresolved (rates), entries stuck
// INCOMPLETE/FAILED, and the table size against gc_thresh3.
func neighAnalysis(ctx context.Context, e *Env, before, after neighSnap, dur float64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n## Neighbour (ARP/NDP) resolution over %.0fs (/proc/net/stat/arp_cache, ndisc_cache; ip neigh)\n", dur)
	var bad []neighEntry
	ipErr := ""
	res, err := e.Runner.Run(ctx, Command{Names: []string{"ip"}, Args: []string{"neigh", "show"}, Timeout: 5 * time.Second})
	switch {
	case err != nil:
		ipErr = err.Error()
	case res.ExitCode != 0:
		ipErr = firstNonEmpty(strings.TrimSpace(res.Stderr), fmt.Sprintf("exit %d", res.ExitCode))
	default:
		bad = parseNeighBad(res.Stdout)
	}
	gws := defaultGateways(e.ProcRoot)

	var signals []string
	haveStats := false
	for _, fam := range []struct {
		name, sysDir string
		a, z         neighStat
	}{
		{"IPv4 ARP", "ipv4", before.arp, after.arp},
		{"IPv6 NDP", "ipv6", before.ndisc, after.ndisc},
	} {
		if fam.z == nil {
			continue
		}
		haveStats = true
		d := func(k string) int64 {
			if fam.a == nil {
				return 0
			}
			return max(0, fam.z[k]-fam.a[k])
		}
		failed, discards, fulls := d("res_failed"), d("unresolved_discards"), d("table_fulls")
		fmt.Fprintf(&b, "%-9s entries %d; in the window: failed resolutions %d (%.2f/s), packets discarded unresolved %d (%.1f/s), table full %d\n",
			fam.name, fam.z["entries"], failed, float64(failed)/dur, discards, float64(discards)/dur, fulls)
		if failed > 0 || discards > 0 {
			signals = append(signals, fmt.Sprintf("[warn] %s: %d resolutions failed and %d packets were discarded while waiting for one in %.0fs: a next hop does not answer, so packets to it are dropped on this host (drop reasons NEIGH_FAILED / NEIGH_QUEUEFULL) and never leave the NIC; UDP senders get no error. See the INCOMPLETE/FAILED entries above; drop_reasons shows which process sends",
				fam.name, failed, discards, dur))
		}
		thresh, ok := readSysctlInt(e.ProcRoot, "net/"+fam.sysDir+"/neigh/default/gc_thresh3")
		if fulls > 0 || (ok && thresh > 0 && fam.z["entries"]*10 >= thresh*9) {
			signals = append(signals, fmt.Sprintf("[warn] %s neighbour table holds %d entries against gc_thresh3 %d (table full %d times in the window): new neighbours cannot be created (NEIGH_CREATEFAIL); raise net.%s.neigh.default.gc_thresh1/2/3",
				fam.name, fam.z["entries"], thresh, fulls, fam.sysDir))
		}
	}
	if !haveStats {
		b.WriteString("(neighbour statistics unavailable)\n")
	}
	switch {
	case ipErr != "":
		fmt.Fprintf(&b, "ip neigh: %s\n", ipErr)
	case len(bad) == 0:
		b.WriteString("no INCOMPLETE or FAILED neighbour entries\n")
	default:
		b.WriteString("neighbour entries not resolved:\n")
		for i, n := range bad {
			if i == 10 {
				fmt.Fprintf(&b, "  ... %d more\n", len(bad)-10)
				break
			}
			note := ""
			if gws[n.addr] {
				note = "  <- the DEFAULT GATEWAY: all traffic leaving the subnet is affected"
			}
			fmt.Fprintf(&b, "  %s dev %s %s%s\n", n.addr, n.dev, n.state, note)
		}
	}
	for _, s := range signals {
		b.WriteString(s + "\n")
	}
	return b.String()
}
