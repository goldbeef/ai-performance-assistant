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
	pid := fs.Int("pid", 0, "怀疑的目标进程 PID（传给每次诊断）")
	extra := fs.String("context", "", "额外背景（传给每次诊断）")
	dir := fs.String("dir", ".", "报告输出目录")
	interval := fs.Duration("interval", time.Second, "采样间隔")
	before := fs.Int("before", 60, "事件报告里附带触发前多少个采样点")
	after := fs.Duration("after", 30*time.Second, "-no-diagnose 时，触发后继续记录多久再写事件文件")
	cooldown := fs.Duration("cooldown", 10*time.Minute, "一次诊断结束后，多久内不再触发新的诊断")
	maxDiag := fs.Int("max-diagnoses", 3, "最多自动诊断几次，达到后退出（控制模型费用）；-no-diagnose 时默认不限")
	duration := fs.Duration("duration", 0, "总监控时长，0 表示一直运行直到 Ctrl-C")
	timeout := fs.Duration("timeout", 20*time.Minute, "单次诊断的超时")
	noDiag := fs.Bool("no-diagnose", false, "只记录事件和时间线，不调用模型")
	listRules := fs.Bool("list-rules", false, "列出触发规则后退出")
	var overrides []string
	fs.Func("rule", "调整规则：name=阈值、name=阈值:持续秒数、name=off，可重复", func(v string) error {
		overrides = append(overrides, v)
		return nil
	})
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "用法: perfdiag watch [flags] [\"现象描述\"]")
		fmt.Fprintln(fs.Output(), "每秒采样系统计数器（CPU、PSI、内存回收、丢包、重传、磁盘延迟），规则触发时自动诊断。")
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
	mode := fmt.Sprintf("触发后自动诊断，冷却 %s，最多 %d 次", *cooldown, *maxDiag)
	if *noDiag {
		mode = fmt.Sprintf("只记录事件，不调用模型，冷却 %s", *cooldown)
	}
	logf("开始监控：%d 条规则，每 %s 采样一次；%s。报告目录 %s。Ctrl-C 结束。", on, *interval, mode, *dir)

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
				logf("停止中：等待正在进行的诊断写完报告…")
				files = append(files, <-done)
			}
			logf("监控结束：%d 次事件，%d 次诊断/记录，%d 次因忙碌或冷却被跳过。", nEvents, nDiag, nSuppressed)
			for _, f := range files {
				if f != "" {
					fmt.Fprintln(os.Stderr, "  "+f)
				}
			}
			return nil
		case ev := <-events:
			nEvents++
			logf("⚠️  事件 %s", ev.Describe())
			switch {
			case busy:
				nSuppressed++
				logf("   正在处理上一个事件，跳过")
				continue
			case time.Now().Before(cooldownUntil):
				nSuppressed++
				logf("   冷却中（到 %s），跳过", cooldownUntil.Format("15:04:05"))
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
				logf("已达到 -max-diagnoses=%d，结束监控。", *maxDiag)
				stop()
			} else if *cooldown > 0 {
				logf("进入冷却，%s 之前不再触发。", cooldownUntil.Format("15:04:05"))
			}
		case <-status.C:
			if last := w.Last(1); len(last) == 1 {
				m := last[0].M
				logf("状态：CPU %.0f%% iowait %.0f%%，PSI cpu/mem/io %.0f/%.0f/%.0f%%，可用内存 %.0f%%；事件 %d，已处理 %d",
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
	fmt.Fprintf(&b, "perfdiag watch 在 %s 检测到异常：%s。请诊断原因。", ev.At.Format("15:04:05"), ev.Describe())
	return b.String()
}

// watchContext gives the model the timeline and how to treat it.
func watchContext(ev watch.Event, extra string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "触发前 %d 秒的逐秒时间线（perfdiag watch 每秒采样；psi_* 为该秒内的停顿百分比，drop_*/retrans/allocstall 为每秒次数，disk_await 单位 ms）：\n", len(ev.Before))
	b.WriteString(watch.Timeline(ev.Before, ev.Rule.Metric, ev.At, 0))
	b.WriteString("\n注意：异常可能很短暂，诊断开始时可能已经结束。先用上面的时间线确认异常的形态（突发还是持续、是否伴随其他指标变化），再用工具采样当前状态，并关注开机以来的累计值和内核日志。如果当前采样已经看不到异常，不要据此认为没有问题：说明异常发生在触发时刻，根据时间线和累计值分析可能的原因，并给出下次异常时应该采集什么。")
	if strings.TrimSpace(extra) != "" {
		fmt.Fprintf(&b, "\n\n%s", strings.TrimSpace(extra))
	}
	return b.String()
}

func eventFileName(dir, kind string, ev watch.Event) string {
	return filepath.Join(dir, fmt.Sprintf("perfdiag-%s-%s-%s.md", kind, ev.At.Format("20060102-150405"), ev.Rule.Name))
}

func diagnoseEvent(ctx context.Context, ag *agent.Agent, meta report.Meta, w *watch.Watcher, ev watch.Event, extra string, timeout time.Duration, dir string) string {
	logf("开始诊断（%s）…", ev.Rule.Name)
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := ag.Diagnose(dctx, agent.Request{Symptom: watchPrompt(ev, meta.Symptom), PID: meta.PID, Context: watchContext(ev, extra)})
	if err != nil {
		res.Incomplete = true
		logf("诊断未正常完成：%v", explain(err))
	}
	meta.Trigger, meta.TriggerAt = ev.Describe(), ev.At
	meta.TimelineBefore = watch.Timeline(ev.Before, ev.Rule.Metric, ev.At, 0)
	meta.TimelineAfter = watch.Timeline(w.Since(ev.At.Add(-time.Millisecond)), ev.Rule.Metric, ev.At, 60)
	path := eventFileName(dir, "watch", ev)
	if err := os.WriteFile(path, []byte(report.Render(meta, res)), 0o644); err != nil {
		logf("写报告失败：%v", err)
		return ""
	}
	logf("报告已写入 %s（%d 轮，%d 次工具调用，%s）", path, res.Turns, len(res.Calls), res.Finished.Sub(res.Started).Round(time.Second))
	return path
}

// recordEvent writes the timelines around an event without calling the model.
func recordEvent(ctx context.Context, w *watch.Watcher, ev watch.Event, after time.Duration, dir string) string {
	select {
	case <-ctx.Done():
	case <-time.After(after):
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# perfdiag watch 事件\n\n| 项 | 值 |\n| --- | --- |\n| 时间 | %s |\n| 事件 | %s |\n\n", ev.At.Format("2006-01-02 15:04:05 MST"), ev.Describe())
	b.WriteString("## 触发前\n\n```text\n" + watch.Timeline(ev.Before, ev.Rule.Metric, ev.At, 0) + "```\n\n")
	b.WriteString("## 触发后\n\n```text\n" + watch.Timeline(w.Since(ev.At.Add(-time.Millisecond)), ev.Rule.Metric, ev.At, 0) + "```\n")
	path := eventFileName(dir, "event", ev)
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		logf("写事件文件失败：%v", err)
		return ""
	}
	logf("事件已记录到 %s", path)
	return path
}
