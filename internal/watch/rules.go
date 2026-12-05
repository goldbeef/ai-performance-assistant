package watch

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Rule fires when Metric stays at or above Threshold (at or below when
// Below is set) for Sustain consecutive samples.
type Rule struct {
	Name      string
	Metric    string
	Threshold float64
	Below     bool
	Sustain   int
	Desc      string
	Disabled  bool
}

func (r Rule) breached(v float64) bool {
	if r.Below {
		return v <= r.Threshold
	}
	return v >= r.Threshold
}

// Condition renders "psi_mem >= 10% for 2s".
func (r Rule) Condition() string {
	op := ">="
	if r.Below {
		op = "<="
	}
	m := metricInfo(r.Metric)
	return fmt.Sprintf("%s %s %s%s for %ds", r.Metric, op, fmtNum(r.Threshold), m.Unit, r.Sustain)
}

// DefaultRules are conservative: each should mean a real, user-visible
// problem on most hosts.
func DefaultRules() []Rule {
	return []Rule{
		{Name: "cpu_pressure", Metric: "psi_cpu", Threshold: 50, Sustain: 5, Desc: "tasks waiting for CPU (PSI cpu some)"},
		{Name: "cpu_saturated", Metric: "cpu_util", Threshold: 95, Sustain: 30, Desc: "CPU saturated"},
		{Name: "cpu_steal", Metric: "cpu_steal", Threshold: 10, Sustain: 10, Desc: "hypervisor stealing CPU"},
		{Name: "cpu_irq_hot", Metric: "cpu_irq_max", Threshold: 50, Sustain: 5, Desc: "one CPU busy with interrupt/softirq work"},
		{Name: "mem_pressure", Metric: "psi_mem", Threshold: 10, Sustain: 2, Desc: "tasks stalled on memory (PSI memory some)"},
		{Name: "low_memory", Metric: "mem_avail", Threshold: 5, Below: true, Sustain: 5, Desc: "MemAvailable very low"},
		{Name: "direct_reclaim", Metric: "allocstall", Threshold: 1, Sustain: 1, Desc: "allocations stalled in direct reclaim"},
		{Name: "oom_kill", Metric: "oom_kill", Threshold: 1, Sustain: 1, Desc: "OOM killer fired"},
		{Name: "io_pressure", Metric: "psi_io", Threshold: 50, Sustain: 5, Desc: "tasks stalled on IO (PSI io some)"},
		{Name: "disk_latency", Metric: "disk_await", Threshold: 100, Sustain: 3, Desc: "disk await high"},
		{Name: "drop_nic", Metric: "drop_nic", Threshold: 10, Sustain: 1, Desc: "NIC dropping packets"},
		{Name: "drop_backlog", Metric: "drop_backlog", Threshold: 1, Sustain: 1, Desc: "softnet backlog dropping packets"},
		{Name: "drop_udp", Metric: "drop_udp", Threshold: 1, Sustain: 1, Desc: "UDP socket buffers dropping datagrams"},
		{Name: "drop_listen", Metric: "drop_listen", Threshold: 1, Sustain: 1, Desc: "TCP accept/SYN queue dropping connections"},
		{Name: "drop_tcpmem", Metric: "drop_tcpmem", Threshold: 1, Sustain: 1, Desc: "TCP receive-memory drops"},
		{Name: "drop_conntrack", Metric: "drop_conntrack", Threshold: 1, Sustain: 1, Desc: "conntrack dropping flows"},
		{Name: "tcp_retrans", Metric: "retrans_pct", Threshold: 5, Sustain: 3, Desc: "TCP retransmission rate high"},
	}
}

// ApplyOverrides changes rules from "name=value", "name=value:sustain" or
// "name=off" specs.
func ApplyOverrides(rules []Rule, specs []string) ([]Rule, error) {
	idx := map[string]int{}
	for i, r := range rules {
		idx[r.Name] = i
	}
	for _, spec := range specs {
		name, val, ok := strings.Cut(strings.TrimSpace(spec), "=")
		i, known := idx[name]
		if !ok || !known {
			return nil, fmt.Errorf("bad -rule %q: want name=value, name=value:sustain or name=off; rules: %s", spec, strings.Join(ruleNames(rules), ", "))
		}
		if val == "off" {
			rules[i].Disabled = true
			continue
		}
		th, sus, hasSus := strings.Cut(val, ":")
		t, err := strconv.ParseFloat(th, 64)
		if err != nil {
			return nil, fmt.Errorf("bad threshold in -rule %q", spec)
		}
		rules[i].Threshold, rules[i].Disabled = t, false
		if hasSus {
			n, err := strconv.Atoi(sus)
			if err != nil || n < 1 {
				return nil, fmt.Errorf("bad sustain in -rule %q (seconds >= 1)", spec)
			}
			rules[i].Sustain = n
		}
	}
	return rules, nil
}

func ruleNames(rules []Rule) []string {
	var n []string
	for _, r := range rules {
		n = append(n, r.Name)
	}
	sort.Strings(n)
	return n
}

// FormatRules lists rules for -list-rules.
func FormatRules(rules []Rule) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-16s %-34s %-8s %s\n", "RULE", "CONDITION", "STATE", "MEANING")
	for _, r := range rules {
		state := "on"
		if r.Disabled {
			state = "off"
		}
		fmt.Fprintf(&b, "%-16s %-34s %-8s %s\n", r.Name, r.Condition(), state, r.Desc)
	}
	return b.String()
}

func fmtNum(v float64) string {
	switch {
	case v == float64(int64(v)):
		return strconv.FormatInt(int64(v), 10)
	case v >= 100:
		return strconv.FormatFloat(v, 'f', 0, 64)
	case v >= 10:
		return strconv.FormatFloat(v, 'f', 1, 64)
	}
	return strconv.FormatFloat(v, 'f', 2, 64)
}
