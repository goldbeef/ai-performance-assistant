package main

import (
	"context"

	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/goldbeef/ai-performance-assistant/internal/agent"
	"github.com/goldbeef/ai-performance-assistant/internal/report"
	"github.com/goldbeef/ai-performance-assistant/internal/tools"
	"github.com/goldbeef/ai-performance-assistant/internal/watch"
)

func runWatch(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	cf := addCommonFlags(fs)
	pid := fs.Int("pid", 0, "PID of the suspected process (passed to every diagnosis)")
	extra := fs.String("context", "", "extra context (passed to every diagnosis)")
	dir := fs.String("dir", ".", "report directory")
	interval := fs.Duration("interval", time.Second, "sampling interval")
	before := fs.Int("before", 60, "number of samples before the trigger to include in the event report")
	after := fs.Duration("after", 30*time.Second, "with -no-diagnose, how long to keep recording after a trigger before writing the event file")
	cooldown := fs.Duration("cooldown", 10*time.Minute, "after a diagnosis, how long before another one may be triggered")
	maxDiag := fs.Int("max-diagnoses", 3, "maximum automatic diagnoses before exiting (caps model cost); unlimited by default with -no-diagnose")
	duration := fs.Duration("duration", 0, "total monitoring time; 0 runs until Ctrl-C")
	timeout := fs.Duration("timeout", 20*time.Minute, "timeout per diagnosis")
	noDiag := fs.Bool("no-diagnose", false, "only record events and timelines; do not call the model")
	listRules := fs.Bool("list-rules", false, "list the trigger rules and exit")
	var overrides []string
	fs.Func("rule", "adjust a rule: name=threshold, name=threshold:sustain_seconds or name=off (repeatable)", func(v string) error {
		overrides = append(overrides, v)
		return nil
	})
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: perfdiag watch [flags] [\"symptom\"]")
		fmt.Fprintln(fs.Output(), "Samples system counters every second (CPU, PSI, memory reclaim, packet drops, retransmits, disk latency) and diagnoses automatically when a rule fires.")
		fs.PrintDefaults()
	}
	symptom, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	rules, err := watch.ApplyOverrides(watch.DefaultRules(), overrides)
	if err != nil {
		return err
	}
	if *noDiag {
		explicit := false
		fs.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "max-diagnoses" })
		if !explicit {
			*maxDiag = int(^uint(0) >> 1)
		}
	}
	if *listRules {
		fmt.Print(watch.FormatRules(rules))
		return nil
	}
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		return err
	}

	var ag *agent.Agent
	var meta report.Meta
	env := tools.NewEnv()
	if !*noDiag {
		if ag, meta, err = cf.build(0); err != nil {
			return err
		}
	}
	meta.Symptom, meta.PID = strings.TrimSpace(symptom), *pid

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
	}

	w := &watch.Watcher{Env: env, Rules: rules, Interval: *interval, Before: *before, Keep: max(*before, 60) + 1200}
	events := make(chan watch.Event, 16)
	go w.Run(ctx, events)

	on := 0
	for _, r := range rules {
		if !r.Disabled {
			on++
		}
	}
	mode := fmt.Sprintf("diagnose on trigger, cooldown %s, at most %d diagnoses", *cooldown, *maxDiag)
	if *noDiag {
		mode = fmt.Sprintf("record events only (no model calls), cooldown %s", *cooldown)
	}
	logf("watching: %d rules, sampling every %s; %s. Reports go to %s. Ctrl-C to stop.", on, *interval, mode, *dir)

	status := time.NewTicker(time.Minute)
	defer status.Stop()
	done := make(chan string, 1)
	busy := false
	var cooldownUntil time.Time
	nEvents, nSuppressed, nDiag := 0, 0, 0
	var files []string

	for {
		select {
		case <-ctx.Done():
			if busy {
				logf("stopping: waiting for the running diagnosis to write its report…")
				files = append(files, <-done)
			}
			logf("watch finished: %d events, %d diagnosed/recorded, %d skipped (busy or cooling down).", nEvents, nDiag, nSuppressed)
			for _, f := range files {
				if f != "" {
					fmt.Fprintln(os.Stderr, "  "+f)
				}
			}
			return nil
		case ev := <-events:
			nEvents++
			logf("⚠️  event %s", ev.Describe())
			switch {
			case busy:
				nSuppressed++
				logf("   still handling the previous event; skipped")
				continue
			case time.Now().Before(cooldownUntil):
				nSuppressed++
				logf("   cooling down (until %s); skipped", cooldownUntil.Format("15:04:05"))
				continue
			case nDiag >= *maxDiag:
				nSuppressed++
				continue
			}
			busy = true
			nDiag++
			go func() {
				if *noDiag {
					done <- recordEvent(ctx, w, ev, *after, *dir)
				} else {
					done <- diagnoseEvent(ctx, ag, meta, w, ev, *extra, *timeout, *dir)
				}
			}()
		case f := <-done:
			busy = false
			files = append(files, f)
			cooldownUntil = time.Now().Add(*cooldown)
			if nDiag >= *maxDiag {
				logf("reached -max-diagnoses=%d; stopping.", *maxDiag)
				stop()
			} else if *cooldown > 0 {
				logf("cooling down; no new trigger before %s.", cooldownUntil.Format("15:04:05"))
			}
		case <-status.C:
			if last := w.Last(1); len(last) == 1 {
				m := last[0].M
				logf("status: CPU %.0f%% iowait %.0f%%, PSI cpu/mem/io %.0f/%.0f/%.0f%%, available memory %.0f%%; events %d, handled %d",
					m["cpu_util"], m["cpu_iowait"], m["psi_cpu"], m["psi_mem"], m["psi_io"], m["mem_avail"], nEvents, nDiag)
			}
		}
	}
}

func logf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "[watch %s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, a...))
}

// watchPrompt is the symptom for a triggered diagnosis.
func watchPrompt(ev watch.Event, userSymptom string) string {
	var b strings.Builder
	if userSymptom != "" {
		fmt.Fprintf(&b, "%s\n\n", userSymptom)
	}
	fmt.Fprintf(&b, "perfdiag watch detected an anomaly at %s: %s. Diagnose the cause.", ev.At.Format("15:04:05"), ev.Describe())
	return b.String()
}

// watchContext gives the model the timeline and how to treat it.
func watchContext(ev watch.Event, extra string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Per-second timeline for the %d seconds before the trigger (perfdiag watch samples every second; psi_* is the stall percentage within that second, drop_*/retrans/allocstall are per-second counts, disk_await is in ms):\n", len(ev.Before))
	b.WriteString(watch.Timeline(ev.Before, ev.Rule.Metric, ev.At, 0))
	b.WriteString("\nNote: the anomaly may be brief and may already be over when the diagnosis starts. First use the timeline above to establish its shape (a burst or sustained, and whether other metrics moved with it), then sample the current state with the tools, and look at since-boot totals and the kernel log. If current samples no longer show the anomaly, do not conclude there is no problem: say that it happened at the trigger time, analyse likely causes from the timeline and the totals, and state what to capture the next time it happens.")
	if strings.TrimSpace(extra) != "" {
		fmt.Fprintf(&b, "\n\n%s", strings.TrimSpace(extra))
	}
	return b.String()
}

func eventFileName(dir, kind string, ev watch.Event) string {
	return filepath.Join(dir, fmt.Sprintf("perfdiag-%s-%s-%s.md", kind, ev.At.Format("20060102-150405"), ev.Rule.Name))
}

func diagnoseEvent(ctx context.Context, ag *agent.Agent, meta report.Meta, w *watch.Watcher, ev watch.Event, extra string, timeout time.Duration, dir string) string {
	logf("diagnosing (%s)…", ev.Rule.Name)
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := ag.Diagnose(dctx, agent.Request{Symptom: watchPrompt(ev, meta.Symptom), PID: meta.PID, Context: watchContext(ev, extra)})
	if err != nil {
		res.Incomplete = true
		logf("diagnosis did not finish: %v", explain(err))
	}
	meta.Trigger, meta.TriggerAt = ev.Describe(), ev.At
	meta.TimelineBefore = watch.Timeline(ev.Before, ev.Rule.Metric, ev.At, 0)
	meta.TimelineAfter = watch.Timeline(w.Since(ev.At.Add(-time.Millisecond)), ev.Rule.Metric, ev.At, 60)
	path := eventFileName(dir, "watch", ev)
	if err := os.WriteFile(path, []byte(report.Render(meta, res)), 0o644); err != nil {
		logf("writing the report failed: %v", err)
		return ""
	}
	logf("report written to %s (%d turns, %d tool calls, %s)", path, res.Turns, len(res.Calls), res.Finished.Sub(res.Started).Round(time.Second))
	return path
}

// recordEvent writes the timelines around an event without calling the model.
func recordEvent(ctx context.Context, w *watch.Watcher, ev watch.Event, after time.Duration, dir string) string {
	select {
	case <-ctx.Done():
	case <-time.After(after):
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# perfdiag watch event\n\n| Item | Value |\n| --- | --- |\n| Time | %s |\n| Event | %s |\n\n", ev.At.Format("2006-01-02 15:04:05 MST"), ev.Describe())
	b.WriteString("## Before the trigger\n\n```text\n" + watch.Timeline(ev.Before, ev.Rule.Metric, ev.At, 0) + "```\n\n")
	b.WriteString("## After the trigger\n\n```text\n" + watch.Timeline(w.Since(ev.At.Add(-time.Millisecond)), ev.Rule.Metric, ev.At, 0) + "```\n")
	path := eventFileName(dir, "event", ev)
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		logf("writing the event file failed: %v", err)
		return ""
	}
	logf("event recorded to %s", path)
	return path
}
