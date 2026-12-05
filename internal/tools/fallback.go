package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// bcc tools compile C against kernel headers at run time, so distro bcc
// packages break on newer kernels (e.g. Ubuntu 22.04's bcc 0.18 on the 6.8 HWE
// kernel: task_struct->state became __state, request->rq_disk was removed,
// finish_task_switch is now finish_task_switch.isra.0). These bpftrace
// equivalents use only stable tracepoints and wildcard kprobes, and avoid
// BEGIN/END probes, which Ubuntu 22.04's bpftrace 0.14 cannot attach
// ("Could not resolve symbol: /proc/self/exe:END_trigger").

// withFallback runs the bcc implementation and, if it fails for any reason,
// the bpftrace one. The model is told which backend produced the data.
func withFallback(bccRun, btRun func() (string, error)) (string, error) {
	out, err := bccRun()
	if err == nil {
		return out, nil
	}
	btOut, btErr := btRun()
	if btErr != nil {
		if errors.Is(btErr, ErrNotFound) {
			return out, err // no bpftrace either: report the bcc failure
		}
		return out + "\n" + btOut, fmt.Errorf("bcc failed (%s); bpftrace fallback also failed: %w", bccReason(out, err), btErr)
	}
	return fmt.Sprintf("[note] bcc failed (%s); data below comes from the bpftrace fallback.\n", bccReason(out, err)) + btOut, nil
}

// bccReason extracts the most informative line from a failed bcc run.
func bccReason(out string, err error) string {
	if errors.Is(err, ErrNotFound) {
		return "not installed"
	}
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if strings.Contains(l, "error:") || strings.HasPrefix(l, "Exception:") || strings.HasPrefix(l, "cannot attach") {
			if len(l) > 160 {
				l = l[:160] + "…"
			}
			return l
		}
	}
	return firstErrLine(err)
}

func firstErrLine(err error) string {
	s := err.Error()
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}

func bpftraceCmd(dur int, args ...string) Command {
	// Attaching probes (especially wildcards) can take several seconds.
	return Command{Names: []string{"bpftrace"}, Args: args, Timeout: time.Duration(dur)*time.Second + 60*time.Second}
}

func runqlatBpftrace(ctx context.Context, e *Env, in Input) (string, error) {
	script := fmt.Sprintf(`tracepoint:sched:sched_wakeup,tracepoint:sched:sched_wakeup_new { @qtime[args->pid] = nsecs; }
tracepoint:sched:sched_switch {
  if (args->prev_state == 0) { @qtime[args->prev_pid] = nsecs; }
  $ns = @qtime[args->next_pid];
  if ($ns) { @usecs = hist((nsecs - $ns) / 1000); }
  delete(@qtime[args->next_pid]);
}
interval:s:%d { clear(@qtime); exit(); }`, in.Duration)
	out, err := runOne(ctx, e, bpftraceCmd(in.Duration, "-e", script))
	out = dropScratchMaps(out)
	if err == nil && in.PID > 0 {
		out = "[note] the bpftrace fallback cannot filter by pid; histogram is system-wide.\n" + out
	}
	return compactCmdLine(out), err
}

func biolatencyBpftrace(ctx context.Context, e *Env, in Input) (string, error) {
	script := fmt.Sprintf(`tracepoint:block:block_rq_issue { @start[args->dev, args->sector] = nsecs; }
tracepoint:block:block_rq_complete /@start[args->dev, args->sector]/ {
  @usecs[args->dev >> 20, args->dev & 0xfffff] = hist((nsecs - @start[args->dev, args->sector]) / 1000);
  delete(@start[args->dev, args->sector]);
}
interval:s:%d { clear(@start); exit(); }`, in.Duration)
	out, err := runOne(ctx, e, bpftraceCmd(in.Duration, "-e", script))
	out = dropScratchMaps(out)
	if err != nil {
		return compactCmdLine(out), err
	}
	out = compactCmdLine(out) + "Histograms are keyed @usecs[major, minor]; device names:\n"
	if parts, rerr := os.ReadFile(filepath.Join(e.ProcRoot, "partitions")); rerr == nil {
		out += string(parts)
	}
	return out, nil
}

func offcpuBpftrace(ctx context.Context, e *Env, in Input) (string, error) {
	filter := ""
	if in.PID > 0 {
		filter = fmt.Sprintf("/pid == %d/ ", in.PID)
	}
	// sched_switch runs in the context of the task leaving the CPU; the
	// finish_task_switch kprobe runs in the task resuming, whose kernel stack
	// still shows where it blocked.
	script := fmt.Sprintf(`tracepoint:sched:sched_switch %s{ @start[args->prev_pid] = nsecs; }
kprobe:finish_task_switch* %s{
  $last = @start[tid];
  if ($last) { @us[kstack(24), ustack(16), comm] = sum((nsecs - $last) / 1000); delete(@start[tid]); }
}
interval:s:%d { clear(@start); exit(); }`, filter, filter, in.Duration)

	res, err := e.Runner.Run(ctx, bpftraceCmd(in.Duration, "-f", "json", "-e", script))
	if err != nil {
		return "", err
	}
	raw := res.Stdout
	res.Stdout = ""
	// Stack-id lookup misses are normal under load; don't flood the model.
	res.Stderr = dropLines(res.Stderr, "failed to look up stack id")
	header := compactCmdLine(formatCmd(res))
	if _, err := checkExit(res); err != nil {
		return header + Truncate(raw, 2000, 0.5), err
	}
	folded, err := bpftraceStacksToFolded(raw)
	if err != nil {
		return header + Truncate(raw, 2000, 0.5), err
	}
	return header + summarizeFolded(folded, in.TopN, "us", true), nil
}

var symOffset = regexp.MustCompile(`\+\d+$`)

// bpftraceStacksToFolded converts `bpftrace -f json` output of a map keyed by
// [kstack, ustack, comm] into folded lines "comm;user...;kernel... value",
// root first. bpftrace prints stacks leaf first, one frame per line.
func bpftraceStacksToFolded(jsonOut string) (string, error) {
	var b strings.Builder
	found := false
	for _, line := range strings.Split(jsonOut, "\n") {
		if !strings.HasPrefix(line, `{"type": "map"`) && !strings.HasPrefix(line, `{"type":"map"`) {
			continue
		}
		var m struct {
			Data map[string]map[string]int64 `json:"data"`
		}
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			return "", fmt.Errorf("parse bpftrace json: %w", err)
		}
		for _, entries := range m.Data {
			found = true
			for key, val := range entries {
				comm, kern, user := splitStackKey(key)
				frames := []string{comm}
				frames = append(frames, reversed(user)...)
				frames = append(frames, reversed(kern)...)
				fmt.Fprintf(&b, "%s %d\n", strings.Join(frames, ";"), val)
			}
		}
	}
	if !found {
		return "", errors.New("bpftrace produced no map output")
	}
	return b.String(), nil
}

// splitStackKey splits "\n    kf1+4\n    kf2\n,\n    uf1\n,comm" into its parts.
func splitStackKey(key string) (comm string, kern, user []string) {
	i := strings.LastIndexByte(key, ',')
	if i < 0 {
		return key, nil, nil
	}
	comm = strings.ReplaceAll(key[i+1:], ";", "_")
	inUser := false
	for _, l := range strings.Split(key[:i], "\n") {
		t := strings.TrimSpace(l)
		switch {
		case t == ",":
			inUser = true
		case t == "":
		default:
			t = strings.ReplaceAll(symOffset.ReplaceAllString(t, ""), ";", "_")
			if inUser {
				user = append(user, t)
			} else {
				kern = append(kern, t)
			}
		}
	}
	return comm, kern, user
}

func reversed(s []string) []string {
	out := make([]string, len(s))
	for i, v := range s {
		out[len(s)-1-i] = v
	}
	return out
}

func dropLines(s, substr string) string {
	var keep []string
	for _, l := range strings.Split(s, "\n") {
		if !strings.Contains(l, substr) {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}

// compactCmdLine collapses the multi-line bpftrace script in the "$ ..."
// header onto one line so the output stays readable.
func compactCmdLine(out string) string {
	if !strings.HasPrefix(out, "$ ") {
		return out
	}
	end := strings.Index(out, "  (exit=")
	if end < 0 {
		return out
	}
	cmd := strings.Join(strings.Fields(out[:end]), " ")
	return cmd + out[end:]
}

var scratchMapLine = regexp.MustCompile(`(?m)^@(qtime|start|dr_start|mr_start)\[.*\n`)

// dropScratchMaps removes leftovers of the bookkeeping maps: events landing
// between clear() and exit() get printed on exit.
func dropScratchMaps(out string) string {
	return scratchMapLine.ReplaceAllString(out, "")
}
