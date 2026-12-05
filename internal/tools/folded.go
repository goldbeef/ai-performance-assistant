package tools

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// foldedSummary runs a bcc tool in folded-stack mode (-f) and condenses its
// output, which can be megabytes, into ranked tables the model can read.
func foldedSummary(ctx context.Context, e *Env, c Command, topN int, unit string, offCPU bool) (string, error) {
	res, err := e.Runner.Run(ctx, c)
	if err != nil {
		return "", err
	}
	stdout := res.Stdout
	res.Stdout = ""
	header := formatCmd(res) // command line, exit code, stderr; no raw stacks
	if _, err := checkExit(res); err != nil {
		return header + Truncate(stdout, 2000, 0.5), err
	}
	return header + summarizeFolded(stdout, topN, unit, offCPU), nil
}

type stackCount struct {
	key   string
	count int64
}

// SummarizeFolded aggregates folded stacks ("comm;frame1;...;leaf count")
// into top processes, top leaf (self) functions and top full stacks.
func SummarizeFolded(folded string, topN int, unit string) string {
	return summarizeFolded(folded, topN, unit, false)
}

// schedFrames are the scheduler internals every off-CPU stack ends in; they
// carry no information about why the thread blocked.
func isSchedFrame(f string) bool {
	switch {
	case strings.HasPrefix(f, "finish_task_switch"), f == "schedule", f == "__schedule",
		strings.HasPrefix(f, "__traceiter_sched_switch"), f == "__switch_to", f == "context_switch":
		return true
	}
	return false
}

func summarizeFolded(folded string, topN int, unit string, offCPU bool) string {
	byProc := map[string]int64{}
	byLeaf := map[string]int64{}
	byStack := map[string]int64{}
	var total int64
	for _, line := range strings.Split(folded, "\n") {
		line = strings.TrimSpace(line)
		i := strings.LastIndexByte(line, ' ')
		if i <= 0 {
			continue
		}
		n, err := strconv.ParseInt(line[i+1:], 10, 64)
		if err != nil || n <= 0 {
			continue
		}
		stack := line[:i]
		frames := strings.Split(stack, ";")
		if offCPU {
			// Drop trailing scheduler frames so the leaf is the blocking call
			// (e.g. ep_poll, futex_wait), keeping at least the process name.
			for len(frames) > 1 && isSchedFrame(frames[len(frames)-1]) {
				frames = frames[:len(frames)-1]
			}
			stack = strings.Join(frames, ";")
		}
		total += n
		byProc[frames[0]] += n
		byLeaf[frames[len(frames)-1]] += n
		byStack[stack] += n
	}
	if total == 0 {
		return "No stacks captured (target idle, wrong pid, or missing symbols).\n"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Total: %d %s across %d unique stacks\n", total, unit, len(byStack))
	section := func(title string, m map[string]int64, render func(string) string) {
		fmt.Fprintf(&b, "\n## %s\n", title)
		for _, sc := range top(m, topN) {
			fmt.Fprintf(&b, "%5.1f%%  %10d  %s\n", 100*float64(sc.count)/float64(total), sc.count, render(sc.key))
		}
	}
	id := func(s string) string { return s }
	section("Top processes", byProc, id)
	section("Top leaf functions (self)", byLeaf, id)
	section("Top stacks (leaf first, process last)", byStack, func(s string) string {
		frames := strings.Split(s, ";")
		// Reverse so the hottest frame reads first; cap depth for readability.
		out := make([]string, 0, len(frames))
		for i := len(frames) - 1; i >= 0; i-- {
			out = append(out, frames[i])
		}
		if len(out) > 16 {
			out = append(out[:15], "...", out[len(out)-1])
		}
		return strings.Join(out, " <- ")
	})
	return b.String()
}

func top(m map[string]int64, n int) []stackCount {
	out := make([]stackCount, 0, len(m))
	for k, v := range m {
		out = append(out, stackCount{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].count != out[j].count {
			return out[i].count > out[j].count
		}
		return out[i].key < out[j].key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}
