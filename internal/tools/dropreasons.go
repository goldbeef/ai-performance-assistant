package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// drop_reasons traces skb:kfree_skb, the tracepoint hit whenever the kernel
// frees a packet as dropped. Since 5.17 it carries an skb_drop_reason, so a
// single probe explains drops at every layer (socket buffers, netfilter, TCP
// state checks, checksums, neighbour resolution, qdisc, ...) including paths
// with no SNMP counter. Older kernels only give the dropping function.

// kfreeSkbFormat returns the tracepoint format file, or "" if unreadable.
func kfreeSkbFormat(sysRoot string) string {
	for _, dir := range []string{"kernel/tracing/events", "kernel/debug/tracing/events"} {
		if data, err := os.ReadFile(filepath.Join(sysRoot, dir, "skb", "kfree_skb", "format")); err == nil {
			return string(data)
		}
	}
	return ""
}

var dropReasonSym = regexp.MustCompile(`\{\s*(\d+),\s*"([A-Z0-9_]+)"\s*\}`)

// parseDropReasons maps reason numbers to names from the format's
// __print_symbolic list.
func parseDropReasons(format string) map[int]string {
	m := map[int]string{}
	for _, sm := range dropReasonSym.FindAllStringSubmatch(format, -1) {
		n, _ := strconv.Atoi(sm[1])
		m[n] = sm[2]
	}
	return m
}

// dropReasonInfo explains a reason. benign marks reasons that are normal in
// small numbers (stray packets, duplicate TCP segments, promiscuous traffic).
type dropReasonInfo struct {
	meaning string
	benign  bool
}

var dropReasonHelp = map[string]dropReasonInfo{
	"NOT_SPECIFIED":           {"no specific reason recorded; the kernel function in LOCATION identifies the path", true},
	"NO_SOCKET":               {"no socket for the destination port (nothing listening, process restarted, or a port scan); for TCP the peer gets a RST", true},
	"SOCKET_CLOSE":            {"socket was closing", true},
	"SOCKET_FILTER":           {"rejected by a socket BPF filter (SO_ATTACH_FILTER)", false},
	"SOCKET_RCVBUFF":          {"socket receive buffer full: the application reads too slowly or SO_RCVBUF/rmem is too small (UDP RcvbufErrors)", false},
	"SOCKET_BACKLOG":          {"TCP socket backlog full while the application held the socket lock", false},
	"PROTO_MEM":               {"protocol memory limit reached (tcp_mem / udp_mem): the whole host is short of socket memory", false},
	"PKT_TOO_SMALL":           {"truncated or malformed packet", false},
	"PKT_TOO_BIG":             {"packet larger than allowed (MTU/GSO)", false},
	"TCP_CSUM":                {"bad TCP checksum: corruption on the link/NIC, or broken checksum offload", false},
	"UDP_CSUM":                {"bad UDP checksum: corruption on the link/NIC, or broken checksum offload", false},
	"IP_CSUM":                 {"bad IP header checksum: corruption on the link/NIC", false},
	"ICMP_CSUM":               {"bad ICMP checksum", false},
	"NETFILTER_DROP":          {"dropped by an iptables/nftables rule (or conntrack); see net_drops for the rules with hits", false},
	"OTHERHOST":               {"packet addressed to another host (promiscuous mode, bridge, or broadcast domain noise)", true},
	"IP_INHDR":                {"invalid IP header", false},
	"IP_RPFILTER":             {"reverse-path filter (rp_filter): the reply would leave by another interface (asymmetric routing)", false},
	"UNICAST_IN_L2_MULTICAST": {"unicast IP inside an L2 multicast/broadcast frame", true},
	"XFRM_POLICY":             {"IPsec policy check failed", false},
	"IP_NOPROTO":              {"no handler for the IP protocol", true},
	"IP_OUTNOROUTES":          {"no route to the destination", false},
	"IP_INNOROUTES":           {"no route for an incoming packet", false},
	"IPV6DISABLED":            {"IPv6 is disabled on the interface", true},
	"TCP_FLAGS":               {"invalid TCP flag combination", true},
	"TCP_ZEROWINDOW":          {"peer sent data into a zero receive window: this host's receiver is not reading", false},
	"TCP_OLD_DATA":            {"duplicate TCP data already received (retransmission after a lost ACK)", true},
	"TCP_OVERWINDOW":          {"TCP data beyond the advertised window", true},
	"TCP_OFOMERGE":            {"out-of-order segment merged into an existing one", true},
	"TCP_RFC7323_PAWS":        {"PAWS check failed (old timestamp): often NAT with tcp_timestamps mixing clients", false},
	"TCP_OLD_SEQUENCE":        {"old TCP sequence number", true},
	"TCP_INVALID_SEQUENCE":    {"TCP sequence outside the window", true},
	"TCP_RESET":               {"TCP RST processed", true},
	"TCP_INVALID_SYN":         {"unexpected SYN on an established connection", true},
	"TCP_CLOSE":               {"segment for a closed TCP connection", true},
	"TCP_FASTOPENMISS":        {"TCP Fast Open cookie miss", true},
	"TCP_OLD_ACK":             {"old TCP ACK", true},
	"TCP_TOO_OLD_ACK":         {"TCP ACK for data never sent or long acked", true},
	"TCP_ACK_UNSENT_DATA":     {"TCP ACK for unsent data", true},
	"TCP_OFO_QUEUE_PRUNE":     {"out-of-order queue pruned under memory pressure", false},
	"TCP_OFO_DROP":            {"out-of-order segment dropped (no memory or out of window)", false},
	"TCP_MINTTL":              {"TTL below IP_MINTTL", false},
	"TCP_MD5NOTFOUND":         {"TCP-MD5 signature expected but missing", false},
	"TCP_MD5UNEXPECTED":       {"unexpected TCP-MD5 signature", false},
	"TCP_MD5FAILURE":          {"TCP-MD5 signature mismatch", false},
	"TCP_LISTEN_OVERFLOW":     {"listen queue overflow: accept() too slow or backlog too small (ListenOverflows)", false},
	"TCP_AOFAILURE":           {"TCP-AO authentication failed", false},
	"SOCKET_RCV_SHUTDOWN":     {"receive side of the socket was shut down", true},
	"NEIGH_CREATEFAIL":        {"could not create a neighbour (ARP/NDP) entry: neighbour table full (gc_thresh3)", false},
	"NEIGH_FAILED":            {"ARP/NDP resolution failed: the next hop does not answer", false},
	"NEIGH_QUEUEFULL":         {"too many packets queued waiting for ARP/NDP resolution", false},
	"NEIGH_DEAD":              {"neighbour entry was being removed", true},
	"TC_EGRESS":               {"dropped by tc egress (classifier/BPF)", false},
	"TC_INGRESS":              {"dropped by tc ingress (classifier/BPF)", false},
	"QDISC_DROP":              {"qdisc dropped the packet (queue full, shaping or AQM); see net_drops qdisc section", false},
	"QDISC_OVERLIMIT":         {"qdisc over its limit", false},
	"QDISC_CONGESTED":         {"qdisc congestion drop (AQM)", false},
	"CPU_BACKLOG":             {"per-CPU input backlog full (net.core.netdev_max_backlog), softirq cannot keep up", false},
	"XDP":                     {"dropped by an XDP program", false},
	"TC_RECLASSIFY_LOOP":      {"tc reclassification loop", false},
	"DEV_READY":               {"device not up/ready", false},
	"DEV_HDR":                 {"could not build the link-layer header", false},
	"FULL_RING":               {"device TX ring full", false},
	"NOMEM":                   {"memory allocation failed", false},
	"HDR_TRUNC":               {"truncated header", false},
	"TAP_FILTER":              {"dropped by tun/tap filter", false},
	"TAP_TXFILTER":            {"dropped by tun/tap TX filter", false},
	"ICMP_INVALID":            {"invalid ICMP packet", true},
	"SKB_UCOPY_FAULT":         {"failed to copy data from user space", false},
	"SKB_GSO_SEG":             {"GSO segmentation failed", false},
	"SKB_CSUM":                {"checksum computation failed", false},
	"FRAG_REASM_TIMEOUT":      {"IP fragment reassembly timed out: a fragment was lost (check MTU / PMTU)", false},
	"FRAG_TOO_FAR":            {"IP fragment too far from the others (ipfrag_max_dist)", false},
	"DUP_FRAG":                {"duplicate IP fragment", true},
	"IP_TUNNEL_ECN":           {"tunnel ECN mismatch", false},
	"BPF_CGROUP_EGRESS":       {"dropped by a cgroup BPF egress program", false},
	"IPV6_BAD_EXTHDR":         {"bad IPv6 extension header", false},
	"IPV6_NDISC_FRAG":         {"fragmented NDP packet", true},
	"IPV6_NDISC_HOP_LIMIT":    {"NDP packet with invalid hop limit", true},
	"IPV6_NDISC_BAD_CODE":     {"NDP packet with invalid code", true},
	"IPV6_NDISC_BAD_OPTIONS":  {"NDP packet with invalid options", true},
	"IPV6_NDISC_NS_OTHERHOST": {"NDP solicitation for another host", true},
	"QUEUE_PURGE":             {"queue purged (socket or device teardown)", true},
	"UNHANDLED_PROTO":         {"no handler for the protocol", true},
}

func protoName(p int64) string {
	switch p {
	case 0x0800:
		return "IPv4"
	case 0x86DD:
		return "IPv6"
	case 0x0806:
		return "ARP"
	case 0:
		return "none"
	}
	return fmt.Sprintf("0x%04x", p)
}

// dropKey is one aggregated (reason, function, protocol) bucket.
type dropKey struct {
	reason int
	loc    string
	proto  int64
}

const dropEnumDecl = "enum skb_drop_reason { SKB_DROP_REASON_PERFDIAG_DECL = 0 };\n"

func dropReasonsTool(ctx context.Context, e *Env, in Input) (string, error) {
	format := kfreeSkbFormat(e.SysRoot)
	if format != "" && !strings.Contains(format, "skbaddr") {
		return "", fmt.Errorf("unexpected skb:kfree_skb tracepoint format")
	}
	// Without the format (tracefs unreadable) assume a modern kernel and let
	// bpftrace decide.
	hasReason := format == "" || strings.Contains(format, " reason;")
	names := parseDropReasons(format)

	key := "0"
	if hasReason {
		key = "(uint32)args->reason"
	}
	probe := fmt.Sprintf("tracepoint:skb:kfree_skb { @drop[%s, ksym(args->location), args->protocol] = count(); }\ninterval:s:%d { exit(); }\n", key, in.Duration)

	res, err := e.Runner.Run(ctx, bpftraceCmd(in.Duration, "-e", probe))
	if err != nil {
		return "", err
	}
	// bpftrace < 0.17 cannot build the tracepoint struct when it has an enum
	// field; declaring the enum first fixes it. Newer versions know the type
	// (BTF) and would reject the redeclaration, so only retry on that error.
	retried := false
	if hasReason && strings.Contains(res.Stderr+res.Stdout, "incomplete type 'enum skb_drop_reason'") {
		retried = true
		if res, err = e.Runner.Run(ctx, bpftraceCmd(in.Duration, "-e", dropEnumDecl+probe)); err != nil {
			return "", err
		}
	}
	raw := res.Stdout
	res.Stdout = ""
	header := compactCmdLine(formatCmd(res))
	if _, err := checkExit(res); err != nil {
		return header + Truncate(raw, 2000, 0.5), err
	}

	counts := map[dropKey]int64{}
	for k, v := range parseBpftraceText(raw).vals["drop"] {
		parts := strings.Split(k, ", ")
		if len(parts) != 3 {
			continue
		}
		r, _ := strconv.Atoi(parts[0])
		p, _ := strconv.ParseInt(parts[2], 10, 64)
		counts[dropKey{r, parts[1], p}] += v
	}

	var b strings.Builder
	b.WriteString(header)
	if retried {
		b.WriteString("[note] bpftrace is too old to read the reason enum directly; retried with an enum declaration.\n")
	}
	b.WriteString(renderDropReasons(counts, names, hasReason, in.Duration, in.TopN))
	return b.String(), nil
}

func renderDropReasons(counts map[dropKey]int64, names map[int]string, hasReason bool, dur, topN int) string {
	if topN <= 0 {
		topN = 15
	}
	sec := float64(max(dur, 1))
	reasonName := func(r int) string {
		if !hasReason {
			return "(unknown: kernel < 5.17)"
		}
		if n, ok := names[r]; ok {
			return n
		}
		return fmt.Sprintf("reason#%d", r)
	}

	type agg struct {
		name   string
		total  int64
		locs   map[string]int64
		protos map[int64]int64
	}
	byReason := map[string]*agg{}
	byLoc := map[string]int64{}
	locReason := map[string]map[string]int64{}
	var total int64
	for k, v := range counts {
		n := reasonName(k.reason)
		if n == "NOT_DROPPED_YET" || n == "CONSUMED" {
			continue // not drops
		}
		a := byReason[n]
		if a == nil {
			a = &agg{name: n, locs: map[string]int64{}, protos: map[int64]int64{}}
			byReason[n] = a
		}
		a.total += v
		a.locs[k.loc] += v
		a.protos[k.proto] += v
		byLoc[k.loc] += v
		if locReason[k.loc] == nil {
			locReason[k.loc] = map[string]int64{}
		}
		locReason[k.loc][n] += v
		total += v
	}
	reasons := make([]*agg, 0, len(byReason))
	for _, a := range byReason {
		reasons = append(reasons, a)
	}
	sort.Slice(reasons, func(i, j int) bool {
		if reasons[i].total != reasons[j].total {
			return reasons[i].total > reasons[j].total
		}
		return reasons[i].name < reasons[j].name
	})

	topOf := func(m map[string]int64, n int) string {
		var parts []string
		for _, kv := range topCountsStr(m, n) {
			parts = append(parts, fmt.Sprintf("%s(%d)", kv.k, kv.v))
		}
		return strings.Join(parts, " ")
	}

	var signals []string
	for _, a := range reasons {
		info, known := dropReasonHelp[a.name]
		rate := float64(a.total) / sec
		where := topOf(a.locs, 2)
		switch {
		case !hasReason:
			// Location-only mode is summarised below.
		case known && info.benign:
			if rate >= 100 {
				signals = append(signals, fmt.Sprintf("[info] %s %.1f/s in %s: %s. Usually harmless, but this rate is high enough to check.", a.name, rate, where, info.meaning))
			}
		case rate >= 1 || a.total >= 20:
			m := info.meaning
			if !known {
				m = "see include/net/dropreason-core.h for this reason"
			}
			signals = append(signals, fmt.Sprintf("[warn] %s %.1f/s (%d in %ds) in %s: %s.", a.name, rate, a.total, dur, where, m))
		default:
			signals = append(signals, fmt.Sprintf("[info] %s: %d drops in %ds in %s.", a.name, a.total, dur, where))
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Traced skb:kfree_skb (every packet the kernel frees as dropped) for %ds: %d drops, %.1f/s.\n\n", dur, total, float64(total)/sec)
	b.WriteString("## Signals\n")
	switch {
	case total == 0:
		fmt.Fprintf(&b, "[ok] no packet was dropped during the %ds window. Intermittent drops may simply not have happened; rerun during the symptom or with a longer duration.\n", dur)
	case !hasReason:
		b.WriteString("[note] this kernel (< 5.17) does not record drop reasons; drops are attributed to the kernel function that freed the packet.\n")
		for _, kv := range topCountsStr(byLoc, 3) {
			b.WriteString(fmt.Sprintf("[info] %s: %d drops (%.1f/s).\n", kv.k, kv.v, float64(kv.v)/sec))
		}
	case len(signals) == 0:
		b.WriteString("[ok] only low rates of normally harmless drops (stray packets, duplicate TCP segments, closed ports).\n")
	default:
		for _, s := range signals {
			b.WriteString(s + "\n")
		}
	}
	if total == 0 {
		return b.String()
	}

	if hasReason {
		b.WriteString("\n## Drops by reason\n")
		fmt.Fprintf(&b, "%-26s %9s %9s  %-18s %s\n", "REASON", "COUNT", "PER_SEC", "PROTOCOLS", "TOP KERNEL FUNCTIONS")
		for i, a := range reasons {
			if i >= topN {
				fmt.Fprintf(&b, "(%d more reasons)\n", len(reasons)-topN)
				break
			}
			var protos []string
			type pc struct {
				p int64
				c int64
			}
			var ps []pc
			for p, c := range a.protos {
				ps = append(ps, pc{p, c})
			}
			sort.Slice(ps, func(i, j int) bool { return ps[i].c > ps[j].c })
			for _, x := range ps {
				protos = append(protos, protoName(x.p))
			}
			fmt.Fprintf(&b, "%-26s %9d %9.1f  %-18s %s\n", a.name, a.total, float64(a.total)/sec, strings.Join(protos, ","), topOf(a.locs, 3))
		}
		b.WriteString("\nMeaning:\n")
		for i, a := range reasons {
			if i >= topN {
				break
			}
			if info, ok := dropReasonHelp[a.name]; ok {
				tag := ""
				if info.benign {
					tag = " (usually harmless in small numbers)"
				}
				fmt.Fprintf(&b, "  %s: %s%s\n", a.name, info.meaning, tag)
			}
		}
	}

	b.WriteString("\n## Drops by kernel function\n")
	fmt.Fprintf(&b, "%-32s %9s  %s\n", "FUNCTION", "COUNT", "REASONS")
	for _, kv := range topCountsStr(byLoc, topN) {
		fmt.Fprintf(&b, "%-32s %9d  %s\n", kv.k, kv.v, topOf(locReason[kv.k], 3))
	}
	return b.String()
}

type strCount struct {
	k string
	v int64
}

// topCountsStr returns the n largest entries, ties broken by key.
func topCountsStr(m map[string]int64, n int) []strCount {
	out := make([]strCount, 0, len(m))
	for k, v := range m {
		out = append(out, strCount{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].v != out[j].v {
			return out[i].v > out[j].v
		}
		return out[i].k < out[j].k
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}
