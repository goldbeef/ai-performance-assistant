package tools

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// cpuCountersEvents are read with perf stat. cache-references/cache-misses
// are the kernel's generic cache events: the last-level cache on most x86
// CPUs, CPU-specific on arm64.
var cpuCountersEvents = []string{"cycles", "instructions", "cache-references", "cache-misses", "task-clock"}

// perfCount is one line of perf stat -x, output.
type perfCount struct {
	value     float64
	supported bool    // false for <not supported>
	counted   bool    // false for <not counted> (e.g. the task never ran)
	running   float64 // percent of the window the counter was scheduled (multiplexing)
}

// parsePerfStat reads perf stat -x, lines: value,unit,event,run_time,pct,...
func parsePerfStat(out string) map[string]perfCount {
	m := map[string]perfCount{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimSpace(line), ",")
		if len(f) < 3 || f[2] == "" {
			continue
		}
		ev := strings.TrimSuffix(strings.TrimSuffix(f[2], ":u"), ":k")
		c := perfCount{supported: true, counted: true, running: 100}
		switch f[0] {
		case "<not supported>":
			c.supported, c.counted = false, false
		case "<not counted>":
			c.counted = false
		default:
			v, err := strconv.ParseFloat(f[0], 64)
			if err != nil {
				continue
			}
			c.value = v
		}
		if len(f) > 4 {
			if p, err := strconv.ParseFloat(f[4], 64); err == nil {
				c.running = p
			}
		}
		m[ev] = c
	}
	return m
}

// cpuCountersReport turns perf stat counts into IPC, cache-miss figures and
// interpreted signals. target names what was measured.
func cpuCountersReport(m map[string]perfCount, target string, dur int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# CPU hardware counters (perf stat, %s, %ds)\n\n## Signals\n", target, dur)
	cyc, ins := m["cycles"], m["instructions"]
	if !cyc.supported || !ins.supported {
		b.WriteString("[warn] hardware performance counters are unavailable (<not supported>): common in VMs " +
			"without a virtual PMU (VirtualBox, many cloud instance sizes, containers without perf access). " +
			"IPC, cache misses and memory-bandwidth contention cannot be measured on this host. Do not rule them " +
			"out: when a process does the same work more slowly while it is not waiting for CPU, blocked or " +
			"throttled, and neighbours stream memory, memory-bandwidth/cache contention stays a candidate, at " +
			"lower confidence. Say that it could not be measured.\n")
	} else if !cyc.counted || cyc.value == 0 {
		b.WriteString("[info] no cycles counted: the target did not run on a CPU during the window (idle or blocked).\n")
	} else {
		ipc := ins.value / cyc.value
		refs, miss := m["cache-references"], m["cache-misses"]
		var mpki, missPct float64
		haveMiss := miss.supported && miss.counted && ins.value > 0
		if haveMiss {
			mpki = miss.value / ins.value * 1000
			if refs.counted && refs.value > 0 {
				missPct = miss.value / refs.value * 100
			}
		}
		switch {
		case ipc < 0.7 && haveMiss && mpki >= 5:
			fmt.Fprintf(&b, "[warn] IPC %.2f with %.1f cache misses per 1000 instructions: the code is stalled on memory "+
				"(memory-bound). If it was faster before with the same work, suspect memory-bandwidth or last-level-cache "+
				"contention from other processes on the same socket (memory-streaming neighbours, noisy neighbour); "+
				"compare with the same counters while the neighbours are paused, or on an idle host.\n", ipc, mpki)
		case ipc < 0.7:
			fmt.Fprintf(&b, "[info] IPC %.2f is low: stalls on memory, branch mispredictions or frequent kernel entry; "+
				"cache misses are %s.\n", ipc, map[bool]string{true: "low, so memory is not the main reason", false: "not available"}[haveMiss])
		default:
			fmt.Fprintf(&b, "[ok] IPC %.2f: the CPU retires instructions efficiently; a slowdown is not from memory stalls.\n", ipc)
		}
		if haveMiss {
			fmt.Fprintf(&b, "[info] cache-misses are the generic event: last-level cache on most x86 CPUs, CPU-specific on arm64. %.1f%% of cache references missed.\n", missPct)
		}
	}
	for _, ev := range cpuCountersEvents {
		if c, ok := m[ev]; ok && c.counted && c.running < 99 {
			b.WriteString("[info] counters were multiplexed (scheduled less than 100% of the window); values are scaled estimates.\n")
			break
		}
	}

	b.WriteString("\n## Counts\n")
	for _, ev := range cpuCountersEvents {
		c, ok := m[ev]
		switch {
		case !ok:
			fmt.Fprintf(&b, "%-17s missing from perf output\n", ev)
		case !c.supported:
			fmt.Fprintf(&b, "%-17s not supported\n", ev)
		case !c.counted:
			fmt.Fprintf(&b, "%-17s not counted\n", ev)
		case ev == "task-clock":
			fmt.Fprintf(&b, "%-17s %.0f ms on CPU (%.2f CPUs busy)\n", ev, c.value, c.value/1000/float64(dur))
		default:
			fmt.Fprintf(&b, "%-17s %.0f (%.0f/s)\n", ev, c.value, c.value/float64(dur))
		}
	}
	return b.String()
}

func cpuCountersTool() *Tool {
	return &Tool{
		Name: "cpu_counters",
		Description: "CPU hardware counters (perf stat) for a process or the whole host: IPC (instructions per " +
			"cycle), cache misses per 1000 instructions and the miss ratio. Use when a process got slower although " +
			"it is not waiting for CPU, not throttled and not blocked: low IPC with many cache misses means it is " +
			"stalled on memory (memory-bandwidth or last-level-cache contention from noisy neighbours). Also use it when a " +
			"process keeps CPUs busy, to tell productive work from stalls (false sharing, contended atomics or locks). Reports " +
			"clearly when the host has no hardware counters (many VMs).",
		Params: PIDOptional | Duration, NeedsRoot: true, HeadFrac: 0.8,
		Run: func(ctx context.Context, e *Env, in Input) (string, error) {
			args := []string{"stat", "-x", ",", "-e", strings.Join(cpuCountersEvents, ",")}
			target := "whole host"
			if in.PID > 0 {
				args = append(args, "-p", strconv.Itoa(in.PID))
				target = "PID " + strconv.Itoa(in.PID)
			} else {
				args = append(args, "-a")
			}
			args = append(args, "--", "sleep", strconv.Itoa(in.Duration))
			res, err := e.Runner.Run(ctx, Command{Names: []string{"perf"}, Args: args,
				Timeout: time.Duration(in.Duration)*time.Second + 30*time.Second})
			if err != nil {
				return "", err
			}
			// perf stat writes the counts to stderr.
			m := parsePerfStat(res.Stderr + "\n" + res.Stdout)
			if len(m) == 0 {
				out, err := checkExit(res)
				if err == nil {
					err = fmt.Errorf("perf stat printed no counters")
				}
				return out, err
			}
			return cpuCountersReport(m, target, in.Duration), nil
		},
	}
}
