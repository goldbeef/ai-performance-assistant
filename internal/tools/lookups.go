package tools

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Syscalls that resolve a path given in a "filename" field. Only those the
// kernel has (arm64 has no stat/open/access) are traced.
var lookupSyscalls = []string{"open", "openat", "openat2", "stat", "lstat", "newstat", "newlstat",
	"newfstatat", "statx", "access", "faccessat", "faccessat2", "execve"}

// Present on every architecture since Linux 4.11; used when tracefs cannot
// be read to check.
// lookupWarnRate is the failed lookups/s per process flagged as a warning.
const lookupWarnRate = 500

// bpftrace's str() keeps 63 characters by default (BPFTRACE_STRLEN=64).
const bpftraceStrMax = 63

var lookupFallback = []string{"openat", "newfstatat", "statx", "faccessat"}

// lookupTracepoints returns the syscalls of lookupSyscalls whose enter
// tracepoint exists and has a filename field.
func lookupTracepoints(sysRoot string) []string {
	for _, dir := range []string{"kernel/tracing/events/syscalls", "kernel/debug/tracing/events/syscalls"} {
		base := filepath.Join(sysRoot, dir)
		if _, err := os.Stat(base); err != nil {
			continue
		}
		var out []string
		for _, s := range lookupSyscalls {
			f, err := os.ReadFile(filepath.Join(base, "sys_enter_"+s, "format"))
			if err == nil && strings.Contains(string(f), " filename;") {
				out = append(out, s)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return lookupFallback
}

// The script does not clear @fn before exiting: on bpftrace 0.14 clear()
// races with probes still updating the map on other CPUs and aborts the run
// ("Could not clear map"), losing every count. The few entries left are
// printed and ignored by the parser.
func failedLookupsScript(syscalls []string, pid, dur int) string {
	var enter, exit []string
	for _, s := range syscalls {
		enter = append(enter, "tracepoint:syscalls:sys_enter_"+s)
		exit = append(exit, "tracepoint:syscalls:sys_exit_"+s)
	}
	filter := ""
	if pid > 0 {
		filter = fmt.Sprintf("/pid == %d/ ", pid)
	}
	return fmt.Sprintf(`%s %s{ @fn[tid] = args->filename; }
%s /@fn[tid]/ { if (args->ret == -2) { @enoent[comm, pid] = count(); @ex[comm, pid] = str(@fn[tid]); } delete(@fn[tid]); }
interval:s:%d { exit(); }
`, strings.Join(enter, ","), filter, strings.Join(exit, ","), dur)
}

var exampleLine = regexp.MustCompile(`^@ex\[(.*)\]: (.*)$`)

type lookupRow struct {
	comm, pid, example string
	count              int64
}

func parseFailedLookups(out string) []lookupRow {
	ex := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if sm := exampleLine.FindStringSubmatch(strings.TrimRight(l, " \r")); sm != nil {
			ex[sm[1]] = sm[2]
		}
	}
	var rows []lookupRow
	for k, v := range parseBpftraceText(out).vals["enoent"] {
		comm, pid := splitCommPID(k)
		rows = append(rows, lookupRow{comm, pid, ex[k], v})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].count > rows[j].count })
	return rows
}

func renderFailedLookups(e *Env, rows []lookupRow, syscalls []string, dur, topN int) string {
	var b strings.Builder
	sec := float64(max(dur, 1))
	fmt.Fprintf(&b, "# Failed path lookups (ENOENT) over %ds, by process (traced: %s)\n", dur, strings.Join(syscalls, ", "))
	b.WriteString("Each failed lookup of a name the kernel has not cached yet leaves a negative dentry (free_memory: slab, dentry-state).\n")
	if len(rows) == 0 {
		b.WriteString("none\n")
		return b.String()
	}
	b.WriteString("    fails/s  process                  last failed path (directory)\n")
	// Short-lived processes (each under 1/s, e.g. a shell's sleep children)
	// are folded into one line per name.
	type small struct {
		n     int
		count int64
	}
	smalls := map[string]*small{}
	var sig []string
	shown := 0
	for _, r := range rows {
		rate := float64(r.count) / sec
		if rate < 1 {
			if smalls[r.comm] == nil {
				smalls[r.comm] = &small{}
			}
			smalls[r.comm].n++
			smalls[r.comm].count += r.count
			continue
		}
		if shown == topN {
			fmt.Fprintf(&b, "  ... more processes at %.1f/s or less\n", rate)
			break
		}
		shown++
		p := r.example
		if p != "" && !strings.HasPrefix(p, "/") {
			// Relative to the process's working directory.
			if cwd, err := os.Readlink(filepath.Join(e.ProcRoot, r.pid, "cwd")); err == nil {
				p = path.Join(cwd, p)
			}
		}
		cut := ""
		if len(r.example) >= bpftraceStrMax {
			cut = " [cut by bpftrace]"
		}
		fmt.Fprintf(&b, "  %9.1f  %-24s %s%s (%s)\n", rate, r.comm+"("+r.pid+")", p, cut, path.Dir(p))
		if rate >= lookupWarnRate {
			sig = append(sig, fmt.Sprintf("  - [warn] %s(%s) fails %.0f lookups/s, e.g. in %s: a loop probing names that do not exist (unique temp names, polling for a file, PATH or library searches); with unique names every one adds a negative dentry", r.comm, r.pid, rate, path.Dir(p)))
		}
	}
	names := make([]string, 0, len(smalls))
	for c := range smalls {
		names = append(names, c)
	}
	sort.Slice(names, func(i, j int) bool { return smalls[names[i]].count > smalls[names[j]].count })
	for _, c := range names {
		fmt.Fprintf(&b, "  %9.1f  %s: %d processes, each under 1/s\n", float64(smalls[c].count)/sec, c, smalls[c].n)
	}
	if len(sig) == 0 {
		sig = append(sig, fmt.Sprintf("  - [ok] no process fails %d or more lookups/s", lookupWarnRate))
	}
	b.WriteString("Signals\n" + strings.Join(sig, "\n") + "\n")
	return b.String()
}

func failedLookupsTool() *Tool {
	return &Tool{
		Name: "failed_lookups",
		Description: "eBPF (bpftrace): which processes look up file paths that do not exist (open/stat/access/exec " +
			"returning ENOENT), per second, with the last missing path and its directory. Use when free_memory " +
			"shows a large dentry slab or millions of negative dentries, to find who creates them; also finds " +
			"processes polling for files or searching long PATH/library paths.",
		Params: PIDOptional | Duration | TopN, NeedsRoot: true, BPF: true, HeadFrac: 0.6,
		Run: func(ctx context.Context, e *Env, in Input) (string, error) {
			syscalls := lookupTracepoints(e.SysRoot)
			res, err := e.Runner.Run(ctx, bpftraceCmd(in.Duration, "-e", failedLookupsScript(syscalls, in.PID, in.Duration)))
			if err != nil {
				return "", err
			}
			raw := res.Stdout
			res.Stdout = ""
			header := compactCmdLine(formatCmd(res))
			if _, err := checkExit(res); err != nil {
				return header + Truncate(raw, 2000, 0.5), err
			}
			topN := in.TopN
			if topN <= 0 {
				topN = 10
			}
			return header + renderFailedLookups(e, parseFailedLookups(raw), syscalls, in.Duration, topN), nil
		},
	}
}
