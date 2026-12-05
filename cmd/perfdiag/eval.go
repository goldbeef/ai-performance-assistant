package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/goldbeef/ai-performance-assistant/internal/eval"
	"github.com/goldbeef/ai-performance-assistant/internal/llm"
)

func runEval(args []string) error {
	fs_ := flag.NewFlagSet("eval", flag.ContinueOnError)
	cf := addCommonFlags(fs_)
	runRe := fs_.String("run", "", "只跑名字匹配这个正则的场景")
	list := fs_.Bool("list", false, "列出场景后退出")
	dir := fs_.String("scenarios", "", "从目录读取场景（*.sh），默认用编进二进制的内置场景")
	out := fs_.String("o", "", "结果目录（默认 eval-<时间>）")
	repeat := fs_.Int("repeat", 1, "每个场景跑几次（模型输出有随机性，多跑几次看通过率）")
	baseline := fs_.String("baseline", "", "上一次的 results.json，用来对比、标出回归")
	noJudge := fs_.Bool("no-judge", false, "不用模型判分，只检查关键词和工具")
	judgeModel := fs_.String("judge-model", "", "判分用的模型（默认和诊断相同）")
	timeout := fs_.Duration("timeout", 10*time.Minute, "单次诊断的超时")
	pause := fs_.Duration("pause", 5*time.Second, "场景之间的最短间隔")
	settleMax := fs_.Duration("settle", 3*time.Minute, "场景之间最多等多久让机器恢复平静（PSI avg60 < 10% 且 load1 < 核数/2），0 表示不等")
	yes := fs_.Bool("yes", false, "确认在本机注入故障（只在一次性虚拟机上运行）")
	fs_.Usage = func() {
		fmt.Fprintln(fs_.Output(), "用法: perfdiag eval [flags]")
		fmt.Fprintln(fs_.Output(), "在本机依次注入故障场景、运行诊断，并按关键词、期望工具和模型判分打分。需要 root，只在一次性虚拟机上运行。")
		fs_.PrintDefaults()
	}
	if err := fs_.Parse(args); err != nil {
		return err
	}
	if fs_.NArg() > 0 {
		return fmt.Errorf("eval 不接受位置参数：%q", fs_.Args())
	}

	var src fs.FS = eval.Builtin()
	if *dir != "" {
		src = os.DirFS(*dir)
	}
	scenarios, err := eval.Load(src)
	if err != nil {
		return err
	}
	if *runRe != "" {
		re, err := regexp.Compile(*runRe)
		if err != nil {
			return fmt.Errorf("-run: %w", err)
		}
		var keep []eval.Scenario
		for _, s := range scenarios {
			if re.MatchString(s.Name) {
				keep = append(keep, s)
			}
		}
		if len(keep) == 0 {
			return fmt.Errorf("-run %q 没有匹配任何场景", *runRe)
		}
		scenarios = keep
	}
	if *list {
		for _, s := range scenarios {
			fmt.Printf("%-18s %s\n", s.Name, s.Description)
		}
		return nil
	}

	var base []eval.Result
	if *baseline != "" {
		if base, err = eval.LoadResults(*baseline); err != nil {
			return err
		}
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return errors.New("eval 会注入故障（tc、iptables、sysctl、cgroup），需要在 Linux 上以 root 运行")
	}
	if !*yes {
		return fmt.Errorf("eval 会在本机注入 %d 个故障场景（修改 tc、iptables、sysctl 并制造负载，结束后会恢复）。请只在一次性虚拟机上运行，确认后加 -yes", len(scenarios))
	}

	ag, meta, err := cf.build(0)
	if err != nil {
		return err
	}
	var judge llm.Provider
	if !*noJudge {
		m := *judgeModel
		if m == "" {
			m = *cf.model
		}
		if judge, err = newProvider(*cf.providerName, m, *cf.baseURL, *cf.effort); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "判分模型: %s / %s\n", judge.Name(), judge.Model())
	}

	if *out == "" {
		*out = "eval-" + time.Now().Format("20060102-150405")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	start := time.Now()
	results, runErr := eval.Run(ctx, eval.Config{
		OutDir: *out, Repeat: *repeat, Timeout: *timeout, Pause: *pause,
		Diagnose: ag.Diagnose, Judge: judge, Meta: meta, Log: os.Stderr, SettleMax: *settleMax,
		// Each diagnosis sees only kernel messages from its own scenario.
		BeforeScenario: func(t time.Time) { cf.env.LogSince = t },
	}, scenarios)

	header := fmt.Sprintf("| 项 | 值 |\n| --- | --- |\n| 时间 | %s |\n| 主机 | %s |\n| 内核 | %s |\n| 诊断模型 | %s |\n| 参数 | max-turns %d，max-duration %ds，repeat %d |",
		start.Format("2006-01-02 15:04"), meta.Host, meta.Kernel, meta.Model, *cf.maxTurns, *cf.maxDur, *repeat)
	if judge != nil {
		header += fmt.Sprintf("\n| 判分模型 | %s / %s（≥ %d 分算通过） |", judge.Name(), judge.Model(), eval.JudgePass)
	}
	if *baseline != "" {
		header += "\n| 基线 | " + *baseline + " |"
	}
	path, err := eval.WriteSummary(*out, results, base, header)
	if err != nil {
		return err
	}
	pass, ran := 0, 0
	for _, r := range results {
		if r.Status != "skip" && r.Status != "error" {
			ran++
		}
		if r.Status == "pass" {
			pass++
		}
	}
	fmt.Fprintf(os.Stderr, "\n通过 %d / %d，用时 %s。汇总：%s\n", pass, ran, time.Since(start).Round(time.Second), path)
	if runErr != nil {
		return fmt.Errorf("评测中断：%w（已完成的结果已写入 %s）", runErr, *out)
	}
	if base != nil {
		if reg := eval.Regressions(results, base); len(reg) > 0 {
			return fmt.Errorf("相对基线有回归：%s", strings.Join(reg, "、"))
		}
	}
	if pass < ran {
		return fmt.Errorf("%d 个场景运行未通过", ran-pass)
	}
	for _, r := range results {
		if r.Status == "error" {
			return fmt.Errorf("有场景运行出错（%s），结果不完整", r.Reason)
		}
	}
	return nil
}
