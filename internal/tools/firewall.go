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
	"time"
)

// Firewall and conntrack drops for net_drops: per-rule counters of DROP /
// REJECT rules (iptables-save -c, ip6tables-save -c, native nft rules with
// counters) and conntrack statistics (/proc/net/stat/nf_conntrack or
// conntrack -S).

type fwRule struct {
	src   string // "iptables", "ip6tables", "nft"
	table string
	chain string
	rule  string // rule text without counters
	pkts  int64
	verb  string // DROP, REJECT, or "policy DROP"
}

func (r fwRule) key() string { return r.src + "\x00" + r.table + "\x00" + r.chain + "\x00" + r.rule }

type fwSnap struct {
	rules       []fwRule
	uncounted   int // nft drop/reject rules without a counter
	ctStat      map[string]int64
	haveIptRule bool // iptables-save printed any table
}

// readFirewall takes one snapshot. fail records commands that failed so the
// second snapshot does not retry them.
func readFirewall(ctx context.Context, e *Env, fail map[string]string) fwSnap {
	var s fwSnap
	run := func(name string, args ...string) (string, bool) {
		if _, failed := fail[name]; failed {
			return "", false
		}
		res, err := e.Runner.Run(ctx, Command{Names: []string{name}, Args: args, Timeout: 10 * time.Second})
		switch {
		case err != nil:
			fail[name] = err.Error()
			return "", false
		case res.ExitCode != 0:
			fail[name] = firstNonEmpty(strings.TrimSpace(res.Stderr), fmt.Sprintf("exit %d", res.ExitCode))
			return "", false
		}
		return res.Stdout, true
	}
	for _, src := range []string{"iptables", "ip6tables"} {
		if out, ok := run(src+"-save", "-c"); ok {
			rules, any := parseIptablesSave(src, out)
			s.rules = append(s.rules, rules...)
			s.haveIptRule = s.haveIptRule || any
		}
	}
	if out, ok := run("nft", "list", "ruleset"); ok {
		rules, uncounted := parseNftRuleset(out, s.haveIptRule)
		s.rules = append(s.rules, rules...)
		s.uncounted = uncounted
	}

	if data, err := os.ReadFile(filepath.Join(e.ProcRoot, "net", "stat", "nf_conntrack")); err == nil {
		s.ctStat = parseConntrackProcStat(string(data))
	} else if out, ok := run("conntrack", "-S"); ok {
		s.ctStat = parseConntrackS(out)
	}
	if len(s.ctStat) == 0 {
		s.ctStat = nil
	}
	return s
}

var (
	iptCountersRe = regexp.MustCompile(`^\[(\d+):(\d+)\]\s+(-A\s+(\S+)\s+.*)$`)
	iptPolicyRe   = regexp.MustCompile(`^:(\S+)\s+(\S+)\s+\[(\d+):(\d+)\]`)
	iptVerbRe     = regexp.MustCompile(`\s-j\s+(DROP|REJECT)\b`)
)

// parseIptablesSave extracts DROP/REJECT rules and DROP policies with their
// packet counters. any reports whether at least one table was printed.
func parseIptablesSave(src, out string) (rules []fwRule, any bool) {
	table := ""
	seen := map[string]int{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "*"):
			table, any = line[1:], true
		case strings.HasPrefix(line, ":"):
			if m := iptPolicyRe.FindStringSubmatch(line); m != nil && m[2] == "DROP" {
				n, _ := strconv.ParseInt(m[3], 10, 64)
				rules = append(rules, fwRule{src: src, table: table, chain: m[1], rule: "policy DROP", pkts: n, verb: "policy DROP"})
			}
		default:
			m := iptCountersRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			v := iptVerbRe.FindStringSubmatch(m[3])
			if v == nil {
				continue
			}
			n, _ := strconv.ParseInt(m[1], 10, 64)
			text := m[3]
			// Identical rules in one chain: keep them apart.
			k := table + m[4] + text
			if seen[k]++; seen[k] > 1 {
				text += fmt.Sprintf("  (#%d)", seen[k])
			}
			rules = append(rules, fwRule{src: src, table: table, chain: m[4], rule: text, pkts: n, verb: v[1]})
		}
	}
	return rules, any
}

var (
	nftCounterRe = regexp.MustCompile(`\bcounter packets (\d+) bytes \d+`)
	nftVerbRe    = regexp.MustCompile(`\b(drop|reject)\b`)
	nftHandleRe  = regexp.MustCompile(`\s*# handle \d+`)
)

// iptables-nft keeps its rules in these tables; they are already covered by
// iptables-save, so skip them in the nft listing to avoid double counting.
var iptCompatTables = map[string]bool{"filter": true, "nat": true, "mangle": true, "raw": true, "security": true}

// parseNftRuleset extracts native nft drop/reject rules. Rules without a
// counter statement cannot be measured and are only counted.
func parseNftRuleset(out string, skipCompat bool) (rules []fwRule, uncounted int) {
	var table, chain string
	skip := false
	seen := map[string]int{}
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		f := strings.Fields(line)
		switch {
		case len(f) >= 3 && f[0] == "table":
			family, name := f[1], f[2]
			table = family + " " + name
			skip = skipCompat && (family == "ip" || family == "ip6") && iptCompatTables[name]
			continue
		case len(f) >= 2 && f[0] == "chain":
			chain = f[1]
			continue
		case line == "}" || line == "" || strings.HasPrefix(line, "type ") || strings.HasPrefix(line, "policy "):
			continue
		}
		if skip || chain == "" || !nftVerbRe.MatchString(line) || strings.HasPrefix(line, "set ") || strings.HasPrefix(line, "elements") {
			continue
		}
		verb := strings.ToUpper(nftVerbRe.FindStringSubmatch(line)[1])
		m := nftCounterRe.FindStringSubmatch(line)
		if m == nil {
			uncounted++
			continue
		}
		n, _ := strconv.ParseInt(m[1], 10, 64)
		text := nftHandleRe.ReplaceAllString(nftCounterRe.ReplaceAllString(line, "counter"), "")
		k := table + chain + text
		if seen[k]++; seen[k] > 1 {
			text += fmt.Sprintf("  (#%d)", seen[k])
		}
		rules = append(rules, fwRule{src: "nft", table: table, chain: chain, rule: text, pkts: n, verb: verb})
	}
	return rules, uncounted
}

// parseConntrackProcStat sums the per-CPU hex rows of /proc/net/stat/nf_conntrack.
// "entries" is global (same on every row), so it is taken once.
func parseConntrackProcStat(s string) map[string]int64 {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) < 2 {
		return nil
	}
	head := strings.Fields(lines[0])
	m := map[string]int64{}
	for i, line := range lines[1:] {
		f := strings.Fields(line)
		for j := 0; j < len(head) && j < len(f); j++ {
			v, err := strconv.ParseInt(f[j], 16, 64)
			if err != nil {
				continue
			}
			if head[j] == "entries" {
				if i == 0 {
					m["entries"] = v
				}
				continue
			}
			m[head[j]] += v
		}
	}
	return m
}

// parseConntrackS sums "cpu=0 found=0 invalid=5 ... drop=0 early_drop=0" lines.
func parseConntrackS(s string) map[string]int64 {
	m := map[string]int64{}
	for _, f := range strings.Fields(s) {
		k, v, ok := strings.Cut(f, "=")
		if !ok || k == "cpu" {
			continue
		}
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			m[k] += n
		}
	}
	return m
}

// renderFirewall writes the firewall and conntrack sections and emits signals.
func renderFirewall(before, after fwSnap, dur float64, fail map[string]string, warn, info func(string, ...any), bootOnly *[]string) string {
	var b strings.Builder
	d := func(a, z int64) float64 { return float64(max(0, z-a)) / dur }

	// ---- conntrack statistics ----
	if after.ctStat != nil {
		r := func(k string) float64 { return d(before.ctStat[k], after.ctStat[k]) }
		b.WriteString("conntrack statistics (summed over CPUs):\n")
		fmt.Fprintf(&b, "  %-16s %10s %14s\n", "COUNTER", "RATE/s", "SINCE_BOOT")
		for _, k := range []string{"new", "found", "invalid", "insert_failed", "drop", "early_drop", "clashres", "error", "icmp_error", "search_restart"} {
			if v, ok := after.ctStat[k]; ok {
				fmt.Fprintf(&b, "  %-16s %10.1f %14d\n", k, r(k), v)
			}
		}
		if v := r("drop") + r("early_drop"); v > 0 {
			warn("conntrack dropped %.1f flows/s (drop %.1f/s, early_drop %.1f/s): the conntrack table is full, new connections are dropped (kernel log \"nf_conntrack: table full, dropping packet\"). Raise net.netfilter.nf_conntrack_max (and nf_conntrack_buckets), shorten timeouts such as nf_conntrack_tcp_timeout_time_wait, or exempt high-volume traffic with NOTRACK in the raw table.",
				v, r("drop"), r("early_drop"))
		}
		if v := r("insert_failed"); v > 0 {
			warn("conntrack insert_failed %.1f/s: two packets of a new flow raced to insert the same entry and one was dropped; typical for UDP DNS when A and AAAA queries leave the same socket in parallel (Kubernetes 5s DNS timeouts). Mitigate with single-request-reopen / TCP DNS / NodeLocal DNSCache.", v)
		}
		if v := r("invalid"); v >= 1 {
			info("conntrack invalid %.1f/s: packets conntrack could not match to a valid state (out-of-window TCP, asymmetric routing, expired entries); they are dropped if a rule drops ctstate INVALID.", v)
		}
		for _, k := range []string{"drop", "early_drop", "insert_failed"} {
			if after.ctStat[k] > 0 && r(k) == 0 {
				*bootOnly = append(*bootOnly, fmt.Sprintf("conntrack %s=%d", k, after.ctStat[k]))
			}
		}
	} else {
		b.WriteString("conntrack statistics: not available (nf_conntrack not loaded, or neither /proc/net/stat/nf_conntrack nor conntrack -S)\n")
	}

	// ---- firewall rules ----
	prev := map[string]int64{}
	for _, r := range before.rules {
		prev[r.key()] = r.pkts
	}
	type row struct {
		r    fwRule
		rate float64
	}
	var rows []row
	for _, r := range after.rules {
		p, ok := prev[r.key()]
		if !ok {
			p = r.pkts
		}
		rows = append(rows, row{r, d(p, r.pkts)})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].rate != rows[j].rate {
			return rows[i].rate > rows[j].rate
		}
		return rows[i].r.pkts > rows[j].r.pkts
	})
	b.WriteString("\nDROP/REJECT rules and DROP policies (iptables-save -c, ip6tables-save -c, native nft rules with counters):\n")
	for _, name := range []string{"iptables-save", "ip6tables-save", "nft", "conntrack"} {
		if msg, ok := fail[name]; ok {
			if strings.Contains(msg, "ermission") || strings.Contains(msg, "not permitted") {
				msg += " (reading firewall counters needs root)"
			}
			fmt.Fprintf(&b, "  %s failed: %s\n", name, msg)
		}
	}
	if len(rows) == 0 {
		b.WriteString("  (no DROP/REJECT rules found)\n")
	} else {
		fmt.Fprintf(&b, "  %-10s %-18s %10s %12s  %s\n", "SOURCE", "TABLE/CHAIN", "PKT/s", "TOTAL", "RULE")
		zero := 0
		shown := 0
		for _, x := range rows {
			if x.r.pkts == 0 {
				zero++
				continue
			}
			if shown == 10 {
				continue
			}
			shown++
			fmt.Fprintf(&b, "  %-10s %-18s %10.1f %12d  %s\n", x.r.src, x.r.table+"/"+x.r.chain, x.rate, x.r.pkts, shorten(x.r.rule, 110))
		}
		var more int
		for _, x := range rows {
			if x.r.pkts > 0 {
				more++
			}
		}
		if more > shown {
			fmt.Fprintf(&b, "  (%d more rules with hits)\n", more-shown)
		}
		if zero > 0 {
			fmt.Fprintf(&b, "  (%d DROP/REJECT rules without hits omitted)\n", zero)
		}
	}
	if after.uncounted > 0 {
		fmt.Fprintf(&b, "  (%d nft drop/reject rules have no counter statement and cannot be measured)\n", after.uncounted)
	}

	var hits []string
	var total float64
	for _, x := range rows {
		if x.rate <= 0 {
			continue
		}
		total += x.rate
		if len(hits) < 3 {
			hits = append(hits, fmt.Sprintf("%s %s/%s %.1f/s: %s", x.r.src, x.r.table, x.r.chain, x.rate, shorten(x.r.rule, 90)))
		}
	}
	if total > 0 {
		warn("firewall rules are dropping/rejecting %.1f pkt/s. Top: %s. Check that these drops are intended (e.g. a deny rule or DROP policy hitting legitimate traffic).", total, strings.Join(hits, "; "))
	} else {
		var past []string
		for _, x := range rows {
			if x.r.pkts > 0 && len(past) < 3 {
				past = append(past, fmt.Sprintf("%s/%s %d pkts", x.r.table, x.r.chain, x.r.pkts))
			}
		}
		if len(past) > 0 {
			*bootOnly = append(*bootOnly, "firewall drops "+strings.Join(past, ", "))
		}
	}
	return b.String()
}
