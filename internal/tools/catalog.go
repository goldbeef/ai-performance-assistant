package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// catalog is the built-in tool set: Brendan Gregg's "Linux performance
// analysis in 60 seconds" checklist, PSI and per-process/cgroup views for the
// USE method, then eBPF drill-down tools.
func catalog() []*Tool {
	return []*Tool{
		// ---- 60-second checklist ----
		{
			Name: "system_overview",
			Description: "Start here. Load averages and uptime, kernel version, CPU count, and Linux PSI " +
				"(pressure stall information) for cpu/memory/io: the share of time tasks were stalled " +
				"waiting on each resource over 10s/60s/300s windows; and the cgroups being throttled by " +
				"their CPU quota right now (cpu.max, sampled over 1 s), with the processes in them; the cgroups " +
				"with an IO limit (io.max) and how close their read/write rates are to it; and the " +
				"processes whose threads queue on futexes while switching often (lock contention candidates, " +
				"invisible in CPU and PSI because the waiters sleep); and the processes near their open-file " +
				"limit (RLIMIT_NOFILE), with fd growth and what the fds point to, plus host-wide file handles.",
			Run: func(ctx context.Context, e *Env, in Input) (string, error) {
				var b strings.Builder
				for _, c := range []Command{
					{Names: []string{"uptime"}},
					{Names: []string{"uname"}, Args: []string{"-r"}},
					{Names: []string{"nproc"}},
				} {
					out, err := runOne(ctx, e, c)
					if err != nil {
						fmt.Fprintf(&b, "%s: %v\n", c.Names[0], err)
						continue
					}
					b.WriteString(out)
				}
				b.WriteString("\n# PSI (/proc/pressure)\n")
				for _, res := range []string{"cpu", "memory", "io"} {
					data, err := os.ReadFile(filepath.Join(e.ProcRoot, "pressure", res))
					if err != nil {
						fmt.Fprintf(&b, "%s: unavailable (%v)\n", res, err)
						continue
					}
					fmt.Fprintf(&b, "[%s]\n%s", res, data)
				}
				// The scans sample over the same window, side by side.
				locks, ios, fds := make(chan string, 1), make(chan string, 1), make(chan string, 1)
				go func() { locks <- lockWaiters(ctx, e) }()
				go func() { ios <- ioThrottledCgroups(ctx, e) }()
				go func() { fds <- fdLimitProcs(ctx, e) }()
				b.WriteString(throttledCgroups(ctx, e))
				b.WriteString(<-ios)
				b.WriteString(<-locks)
				b.WriteString(<-fds)
				return b.String(), nil
			},
		},
		{
			Name: "kernel_log",
			Description: "Last 80 lines of the kernel ring buffer (dmesg -T). Look for OOM kills, " +
				"hung tasks, NIC/disk errors, soft lockups, TCP drops, throttling messages.",
			NeedsRoot: true,
			HeadFrac:  0.1,
			Run: func(ctx context.Context, e *Env, in Input) (string, error) {
				res, err := e.Runner.Run(ctx, Command{Names: []string{"dmesg"}, Args: []string{"-T"}, Timeout: 10 * time.Second})
				if err != nil {
					return "", err
				}
				note := ""
				if !e.LogSince.IsZero() {
					var hidden int
					res.Stdout, hidden = dmesgSince(res.Stdout, e.LogSince)
					if hidden > 0 {
						note = fmt.Sprintf("[note] %d kernel messages from before %s are omitted.\n", hidden, e.LogSince.Format("15:04:05"))
					}
				}
				res.Stdout = note + tailLines(res.Stdout, 80)
				return checkExit(res)
			},
		},
		{
			Name: "vmstat",
			Description: "System-wide vmstat sampled every second: run queue (r), blocked (b), " +
				"free/buff/cache memory, swap in/out (si/so), block io (bi/bo), interrupts and " +
				"context switches, CPU user/sys/idle/iowait/steal. The first row is since boot; ignore it.",
			Params: Duration,
			Run: func(ctx context.Context, e *Env, in Input) (string, error) {
				return runOne(ctx, e, sampled([]string{"vmstat"}, in.Duration, "-w", "1", strconv.Itoa(in.Duration+1)))
			},
		},
		{
			Name: "mpstat",
			Description: "Per-CPU utilisation (mpstat -P ALL 1): spot single hot CPUs, imbalance, " +
				"high %sys/%irq/%soft or %steal. Output is per second per CPU, then averages.",
			Params:   Duration,
			HeadFrac: 0.2,
			Run: func(ctx context.Context, e *Env, in Input) (string, error) {
				return runOne(ctx, e, sampled([]string{"mpstat"}, in.Duration, "-P", "ALL", "1", strconv.Itoa(in.Duration)))
			},
		},
		{
			Name: "pidstat",
			Description: "Per-process CPU (-u), disk IO (-d) and context switches (-w, voluntary " +
				"cswch/s vs involuntary nvcswch/s) sampled every second. With pid, threads of that " +
				"process (-t) are shown.",
			Params:   PIDOptional | Duration,
			HeadFrac: 0.2,
			Run: func(ctx context.Context, e *Env, in Input) (string, error) {
				args := []string{"-u", "-d", "-w"}
				if in.PID > 0 {
					args = append(args, "-t", "-p", strconv.Itoa(in.PID))
				}
				args = append(args, "1", strconv.Itoa(in.Duration))
				return runOne(ctx, e, sampled([]string{"pidstat"}, in.Duration, args...))
			},
		},
		{
			Name: "iostat",
			Description: "Extended per-device disk stats (iostat -xz 1): r/s, w/s, rkB/s, wkB/s, " +
				"r_await/w_await latency in ms, aqu-sz queue depth, %util. Idle devices are hidden.",
			Params:   Duration,
			HeadFrac: 0.2,
			Run: func(ctx context.Context, e *Env, in Input) (string, error) {
				return runOne(ctx, e, sampled([]string{"iostat"}, in.Duration, "-xz", "1", strconv.Itoa(in.Duration+1)))
			},
		},
		{
			Name: "free_memory",
			Description: "Memory summary (free -m), a page cache analysis and the full /proc/meminfo. " +
				"The analysis splits the file cache into Active(file)/Inactive(file), shows what is not cheap " +
				"to drop (Shmem/tmpfs, dirty+writeback vs. vm.dirty_* thresholds, mapped pages), and measures " +
				"reclaim over the window from /proc/vmstat: workingset refaults (cache thrashing), kswapd vs. " +
				"direct reclaim scans, activate/deactivate, major faults, with flagged signals; and kernel slab " +
				"memory (not in any process): its share of RAM and growth, the largest /proc/slabinfo caches and " +
				"negative dentries.",
			Params: Duration,
			Run:    freeMemory,
		},
		{
			Name: "net_dev",
			Description: "Network interface throughput (sar -n DEV 1): rx/tx packets and kB per " +
				"second and %ifutil, to spot saturated or unexpectedly busy NICs.",
			Params:   Duration,
			HeadFrac: 0.2,
			Run: func(ctx context.Context, e *Env, in Input) (string, error) {
				return runOne(ctx, e, sampled([]string{"sar"}, in.Duration, "-n", "DEV", "1", strconv.Itoa(in.Duration)))
			},
		},
		{
			Name: "tcp_stats",
			Description: "TCP health: connection-state analysis from /proc/net/tcp{,6} snapshots taken before " +
				"and after the window (count per state; TIME_WAIT by destination vs ip_local_port_range for " +
				"ephemeral-port exhaustion, vs tcp_max_tw_buckets, and the short-connection rate; CLOSE_WAIT by " +
				"owning process and port, how many lasted the whole window and how many were added (leak); " +
				"SYN_SENT/SYN_RECV/FIN_WAIT pile-ups); the connections limited by a buffer during the window " +
				"(ss -tinmp: sending time spent rwnd_limited or sndbuf_limited, full send or receive buffers) and " +
				"settings that cap every window (tcp_window_scaling or tcp_moderate_rcvbuf off, tcp_rmem/tcp_wmem maxima far below the defaults); then sar -n TCP,ETCP 1 (opens/s, retrans/s, segment " +
				"errors) and the ss -s summary.",
			Params:   Duration,
			HeadFrac: 0.6,
			Run:      tcpStats,
		},
		{
			Name: "net_drops",
			Description: "Packet drops and errors along the whole network path, sampled over the duration: " +
				"per-interface drop/error counters (/sys/class/net statistics: rx_dropped, rx_missed/fifo " +
				"ring overflows, CRC/frame errors, tx drops), NIC driver counters (ethtool -S, ring size via " +
				"ethtool -g), tc qdisc drops/overlimits/backlog (tc -s qdisc: shaping, AQM, fifo tail drops, and " +
				"netem impairment with its parameters), kernel backlog drops and time_squeeze " +
				"(/proc/net/softnet_stat), and protocol " +
				"stack counters (the netstat -s data: UDP RcvbufErrors/SndbufErrors/NoPorts, TCP retransmission " +
				"rate and RTO timeouts, accept-queue overflows, socket-memory drops), neighbour (ARP/NDP) resolution " +
				"(failed resolutions and packets discarded while unresolved in the window, INCOMPLETE/FAILED entries, " +
				"the default gateway among them, table size vs gc_thresh3), conntrack table usage and " +
				"statistics (drop/early_drop when the table is full, insert_failed races, invalid), and per-rule " +
				"counters of firewall DROP/REJECT rules and DROP policies (iptables-save -c, ip6tables-save -c, " +
				"nft; needs root). " +
				"Rates per second and since-boot totals, with interpreted signals first. Use for packet loss, " +
				"retransmits, timeouts, or any network symptom.",
			Params:     Duration,
			HeadFrac:   0.7,
			LongWindow: true,
			Run:        netDrops,
		},
		{
			Name: "tcp_tuning",
			Description: "Are TCP buffer/window settings reasonable for this host? Reads tcp_window_scaling, " +
				"tcp_rmem, tcp_wmem, tcp_moderate_rcvbuf, tcp_adv_win_scale, net.core.rmem_max/wmem_max/" +
				"rmem_default/wmem_default, tcp_mem vs current TCP memory, sack/timestamps, congestion control; " +
				"computes the per-connection throughput ceiling (window / RTT) against the NIC speed and the " +
				"p90 RTT of live connections; and checks live connections (ss -tin) for missing window scaling " +
				"and for which buffer limits them: rwnd_limited (the peer's receive window), our send buffer " +
				"(sndbuf_limited, or full and smaller than cwnd), or our receive buffer full of unread data " +
				"(this host is the slow receiver; tells SO_RCVBUF-pinned buffers from slow-reading applications), " +
				"grouped by process. " +
				"Use for slow bulk transfers, low throughput on long-RTT links, or replication/backup lag.",
			HeadFrac: 0.7,
			Run:      tcpTuning,
		},
		// ---- per-process / cgroup ----
		{
			Name: "process_info",
			Description: "Details of one process: /proc/<pid>/status (state, threads, RSS, " +
				"voluntary/nonvoluntary context switches), selected limits, scheduler stats, open fd " +
				"count and what the fds point to (files by path, sockets, pipes), and its cgroup's CPU throttling (cpu.stat nr_throttled/throttled_usec, cpu.max), " +
				"memory usage/limit/events and PSI. Use for containers and Kubernetes pods.",
			Params: PIDRequired,
			Run:    processInfo,
		},
		// ---- eBPF drill-down ----
		{
			Name: "runqlat",
			Description: "eBPF (bcc runqlat, bpftrace fallback): histogram of CPU run-queue latency, i.e. how long " +
				"runnable threads waited for a CPU. Long tails point to CPU saturation, cgroup " +
				"throttling or noisy neighbours; a classic cause of P99 jitter.",
			Params: PIDOptional | Duration, NeedsRoot: true, BPF: true,
			Run: func(ctx context.Context, e *Env, in Input) (string, error) {
				args := []string{}
				if in.PID > 0 {
					args = append(args, "-p", strconv.Itoa(in.PID))
				}
				args = append(args, strconv.Itoa(in.Duration), "1")
				return withFallback(
					func() (string, error) { return runOne(ctx, e, sampled(bcc("runqlat"), in.Duration, args...)) },
					func() (string, error) { return runqlatBpftrace(ctx, e, in) },
				)
			},
		},
		{
			Name: "biolatency",
			Description: "eBPF (bcc biolatency -D, bpftrace fallback): per-disk histogram of block IO latency from " +
				"issue to completion. Shows outliers and multi-modal latency that iostat averages hide.",
			Params: Duration, NeedsRoot: true, BPF: true,
			Run: func(ctx context.Context, e *Env, in Input) (string, error) {
				return withFallback(
					func() (string, error) {
						return runOne(ctx, e, sampled(bcc("biolatency"), in.Duration, "-D", strconv.Itoa(in.Duration), "1"))
					},
					func() (string, error) { return biolatencyBpftrace(ctx, e, in) },
				)
			},
		},
		{
			Name: "cpu_profile",
			Description: "eBPF (bcc profile at 49 Hz): on-CPU stack sampling, summarised as top " +
				"processes, top leaf functions and top full stacks with sample share. Answers 'what " +
				"code is burning CPU'.",
			Params: PIDOptional | Duration | TopN, NeedsRoot: true, BPF: true,
			Run: func(ctx context.Context, e *Env, in Input) (string, error) {
				args := []string{"-F", "49", "-f"}
				if in.PID > 0 {
					args = append(args, "-p", strconv.Itoa(in.PID))
				}
				args = append(args, strconv.Itoa(in.Duration))
				return foldedSummary(ctx, e, sampled(bcc("profile"), in.Duration, args...), in.TopN, "samples", false)
			},
		},
		{
			Name: "offcpu_profile",
			Description: "eBPF (bcc offcputime, bpftrace fallback): stacks where threads blocked off-CPU (locks, IO, " +
				"sleeps, page faults) weighted by blocked time in microseconds, summarised as top " +
				"processes, leaf functions and stacks. Answers 'what is the service waiting on'. " +
				"Prefer passing pid; system-wide is heavier.",
			Params: PIDOptional | Duration | TopN, NeedsRoot: true, BPF: true,
			Run: func(ctx context.Context, e *Env, in Input) (string, error) {
				args := []string{"-f"}
				if in.PID > 0 {
					args = append(args, "-p", strconv.Itoa(in.PID))
				}
				args = append(args, strconv.Itoa(in.Duration))
				return withFallback(
					func() (string, error) {
						return foldedSummary(ctx, e, sampled(bcc("offcputime"), in.Duration, args...), in.TopN, "us", true)
					},
					func() (string, error) { return offcpuBpftrace(ctx, e, in) },
				)
			},
		},
		{
			Name: "tcp_retrans",
			Description: "eBPF (bcc tcpretrans -c): count TCP retransmissions per flow " +
				"(local/remote address:port) during the window. Non-empty output means packet loss " +
				"or congestion on those paths.",
			Params: Duration, NeedsRoot: true, BPF: true, HeadFrac: 0.3,
			Run: func(ctx context.Context, e *Env, in Input) (string, error) {
				d := time.Duration(in.Duration) * time.Second
				return runOne(ctx, e, Command{Names: bcc("tcpretrans"), Args: []string{"-c"}, StopAfter: d, Timeout: d + 20*time.Second})
			},
		},
		{
			Name: "syscall_count",
			Description: "eBPF (bpftrace): count system calls during the window. Without pid, " +
				"counts per process name; with pid, counts per syscall for that process. Spots " +
				"syscall storms (futex, epoll_wait, read/write, mmap) and busy processes.",
			Params: PIDOptional | Duration, NeedsRoot: true, BPF: true, HeadFrac: 0.1,
			Run: func(ctx context.Context, e *Env, in Input) (string, error) {
				var script string
				if in.PID > 0 {
					script = fmt.Sprintf("tracepoint:syscalls:sys_enter_* /pid == %d/ { @[probe] = count(); } interval:s:%d { exit(); }", in.PID, in.Duration)
				} else {
					script = fmt.Sprintf("tracepoint:raw_syscalls:sys_enter { @[comm] = count(); } interval:s:%d { exit(); }", in.Duration)
				}
				// Attaching to every syscalls tracepoint can take several seconds.
				c := Command{Names: []string{"bpftrace"}, Args: []string{"-e", script}, Timeout: time.Duration(in.Duration)*time.Second + 60*time.Second}
				return runOne(ctx, e, c)
			},
		},
		{
			Name: "direct_reclaim",
			Description: "eBPF (bpftrace): which processes stall in memory reclaim and for how long. Traces " +
				"global direct reclaim (free memory below the min watermark), memcg reclaim (a cgroup at " +
				"memory.high/max, common in containers), direct compaction and reclaim throttling. Reports " +
				"stall-latency histograms and per-process stall count/total/max and pages reclaimed. Use when " +
				"free_memory shows allocstall/pgscan_direct/compact_stall, memory PSI, or a cgroup near its " +
				"memory limit, and latency spikes are unexplained.",
			Params: PIDOptional | Duration | TopN, NeedsRoot: true, BPF: true, HeadFrac: 0.6,
			Run: directReclaimTool,
		},
		{
			Name: "drop_reasons",
			Description: "eBPF (bpftrace on tracepoint skb:kfree_skb): why the kernel drops packets. Counts every " +
				"dropped packet by kernel drop reason (kernel >= 5.17: e.g. NETFILTER_DROP, SOCKET_RCVBUFF, " +
				"NO_SOCKET, TCP_CSUM, NEIGH_FAILED, IP_RPFILTER, QDISC_DROP, CPU_BACKLOG), the kernel function " +
				"that dropped it and the protocol, with an explanation of each reason. Covers drop paths that " +
				"have no SNMP counter. Use after net_drops when the layer is unclear, or to confirm the cause.",
			Params: Duration | TopN, NeedsRoot: true, BPF: true, HeadFrac: 0.7,
			Run: dropReasonsTool,
		},
		{
			Name: "tcp_conn",
			Description: "Per-peer TCP health from two `ss -tinop` samples (no eBPF): for each peer (outbound " +
				"addr:port, or inbound addr -> local listening port) shows srtt p50/p90/max vs minrtt (base " +
				"latency; srtt far above it = queueing), RTT jitter, retransmission rate during the window, " +
				"spurious retransmits (DSACK = reordering), and connections stuck in RTO backoff, with the owning " +
				"process. Use when calls to some peers are slow or time out, to measure network latency, or to " +
				"find which peer retransmits.",
			Params: PIDOptional | Duration | TopN, HeadFrac: 0.7,
			Run: tcpConn,
		},
		{
			Name: "cpu_irq",
			Description: "Interrupt balance and CPU frequency (file reads, no eBPF): per-CPU hardirq/softirq time, " +
				"softirq rates by type and CPU (NET_RX, TIMER, BLOCK...), the busiest hardware IRQs with their " +
				"CPU distribution and smp_affinity, NIC receive queues, RPS masks (incl. lo) and irqbalance; " +
				"cpufreq current vs max frequency, governor, caps and thermal throttling counters. Use when one " +
				"CPU is hot in mpstat (%soft/%irq) while others idle, when packet processing seems CPU-bound, or " +
				"when compute is slower than expected with nothing else saturated.",
			Params: Duration, HeadFrac: 0.6,
			Run: cpuIRQ,
		},
		cpuCountersTool(),
		failedLookupsTool(),
	}
}

// bcc returns candidate paths for a bcc tool across distributions.
func bcc(name string) []string {
	return []string{
		name + "-bpfcc",                // Debian/Ubuntu
		"/usr/share/bcc/tools/" + name, // RHEL/Fedora/Arch
		"/usr/sbin/" + name + "-bpfcc", // Debian when sbin is not in PATH
		name,
	}
}

// sampled builds a command that samples for dur seconds, with a hard timeout
// leaving room for start-up (BPF compilation can take a few seconds).
func sampled(names []string, dur int, args ...string) Command {
	return Command{Names: names, Args: args, Timeout: time.Duration(dur)*time.Second + 30*time.Second}
}

func runOne(ctx context.Context, e *Env, c Command) (string, error) {
	res, err := e.Runner.Run(ctx, c)
	if err != nil {
		return "", err
	}
	return checkExit(res)
}

// checkExit formats a result and turns an unexpected failure into an error
// while still returning whatever output was produced.
func checkExit(res CmdResult) (string, error) {
	out := formatCmd(res)
	if res.TimedOut {
		return out, fmt.Errorf("%s timed out after %.0fs", filepath.Base(res.Path), res.Elapsed.Seconds())
	}
	if res.ExitCode != 0 && !res.Interrupted {
		return out, fmt.Errorf("%s exited with code %d", filepath.Base(res.Path), res.ExitCode)
	}
	return out, nil
}

func processInfo(ctx context.Context, e *Env, in Input) (string, error) {
	pdir := filepath.Join(e.ProcRoot, strconv.Itoa(in.PID))
	var b strings.Builder
	read := func(name string) (string, error) {
		data, err := os.ReadFile(filepath.Join(pdir, name))
		return string(data), err
	}

	comm, _ := read("comm")
	exe, _ := os.Readlink(filepath.Join(pdir, "exe"))
	fmt.Fprintf(&b, "# pid %d comm=%s exe=%s\n", in.PID, strings.TrimSpace(comm), exe)

	if s, err := read("status"); err == nil {
		b.WriteString("\n# status\n")
		b.WriteString(s)
	} else {
		return "", fmt.Errorf("read status: %w", err)
	}
	if s, err := read("limits"); err == nil {
		b.WriteString("\n# limits (selected)\n")
		for _, l := range strings.Split(s, "\n") {
			if strings.HasPrefix(l, "Limit") || strings.HasPrefix(l, "Max open files") ||
				strings.HasPrefix(l, "Max processes") || strings.HasPrefix(l, "Max locked memory") ||
				strings.HasPrefix(l, "Max address space") {
				b.WriteString(l + "\n")
			}
		}
	}
	if s, err := read("sched"); err == nil {
		b.WriteString("\n# sched (first 30 lines)\n")
		lines := strings.Split(s, "\n")
		if len(lines) > 30 {
			lines = lines[:30]
		}
		b.WriteString(strings.Join(lines, "\n") + "\n")
	}
	if n, ok := countFDs(e.ProcRoot, strconv.Itoa(in.PID)); ok {
		fmt.Fprintf(&b, "\n# open fds: %d\n", n)
		if t := fdTargets(e.ProcRoot, strconv.Itoa(in.PID), 8); t != "" {
			b.WriteString("fds point to: " + t + "\n")
		}
	}

	cg, err := read("cgroup")
	if err != nil {
		return b.String(), nil
	}
	b.WriteString("\n# cgroup\n" + cg)
	b.WriteString(cgroupStats(e, cg))
	return b.String(), nil
}

// cgroupStats reads CPU/memory/PSI files for a process's cgroup (v2, with a
// v1 cpu-controller fallback).
func cgroupStats(e *Env, procCgroup string) string {
	var b strings.Builder
	cgRoot := filepath.Join(e.SysRoot, "fs", "cgroup")
	dump := func(dir string, files ...string) {
		for _, f := range files {
			data, err := os.ReadFile(filepath.Join(dir, f))
			if err != nil {
				continue
			}
			fmt.Fprintf(&b, "[%s]\n%s", f, data)
			if len(data) > 0 && data[len(data)-1] != '\n' {
				b.WriteByte('\n')
			}
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(procCgroup), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		ctrls, path := parts[1], filepath.Clean("/"+parts[2])
		switch {
		case parts[0] == "0" && ctrls == "": // cgroup v2 unified
			dir := filepath.Join(cgRoot, path)
			b.WriteString("\n# cgroup v2 " + path + "\n")
			dump(dir, "cpu.max", "cpu.stat", "cpu.pressure", "memory.current", "memory.max", "memory.high", "memory.events", "memory.pressure", "io.pressure")
		case strings.Contains(ctrls, "cpu") && !strings.Contains(ctrls, "cpuset"):
			dir := filepath.Join(cgRoot, ctrls, path)
			b.WriteString("\n# cgroup v1 " + ctrls + " " + path + "\n")
			dump(dir, "cpu.cfs_quota_us", "cpu.cfs_period_us", "cpu.stat")
		case ctrls == "memory":
			dir := filepath.Join(cgRoot, "memory", path)
			b.WriteString("\n# cgroup v1 memory " + path + "\n")
			dump(dir, "memory.usage_in_bytes", "memory.limit_in_bytes", "memory.failcnt")
		}
	}
	return b.String()
}
