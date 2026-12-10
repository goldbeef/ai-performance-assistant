package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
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
	runRe := fs_.String("run", "", "only run scenarios whose name matches this regexp")
	list := fs_.Bool("list", false, "list the scenarios and exit")
	dir := fs_.String("scenarios", "", "scenario directory (default $LAB_ROOT/scenarios; the scenarios live in linux-performance-lab)")
	out := fs_.String("o", "", "results directory (default eval-<time>)")
	repeat := fs_.Int("repeat", 1, "runs per scenario (model output varies; repeat to measure the pass rate)")
	baseline := fs_.String("baseline", "", "results.json of an earlier run, to compare against and flag regressions")
	noJudge := fs_.Bool("no-judge", false, "skip the model judge; check keywords and tools only")
	judgeModel := fs_.String("judge-model", "", "model for the judge (default: same as the diagnosis)")
	timeout := fs_.Duration("timeout", 10*time.Minute, "timeout per diagnosis")
	pause := fs_.Duration("pause", 5*time.Second, "minimum pause between scenarios")
	settleMax := fs_.Duration("settle", 3*time.Minute, "how long to wait at most between scenarios for the host to settle (PSI avg60 < 10% and load1 < CPUs/2); 0 disables")
	health := fs_.Bool("health-check", false, "diagnose without the scenario's symptom or PID (health-check mode, as perfdiag with no arguments); grading is unchanged")
	yes := fs_.Bool("yes", false, "confirm injecting faults into this host (run only on a disposable VM)")
	fs_.Usage = func() {
		fmt.Fprintln(fs_.Output(), "usage: perfdiag eval [flags]")
		fmt.Fprintln(fs_.Output(), "Injects fault scenarios into this host one by one, runs a diagnosis for each and scores it by keywords, expected tools and a model judge. Needs root; run only on a disposable VM.")
		fs_.PrintDefaults()
	}
	if err := fs_.Parse(args); err != nil {
		return err
	}
	if fs_.NArg() > 0 {
		return fmt.Errorf("eval takes no positional arguments: %q", fs_.Args())
	}

	scenarioDir, labRoot, err := eval.ResolveDir(*dir)
	if err != nil {
		return err
	}
	if labRoot != "" {
		// Lab scenarios find their shared library through LAB_ROOT.
		os.Setenv("LAB_ROOT", labRoot)
	}
	scenarios, err := eval.Load(os.DirFS(scenarioDir))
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
			return fmt.Errorf("-run %q matches no scenario", *runRe)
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
		return errors.New("eval injects faults (tc, iptables, sysctl, cgroups) and must run as root on Linux")
	}
	if !*yes {
		return fmt.Errorf("eval will inject %d fault scenarios into this host (changing tc, iptables and sysctls and generating load; all restored afterwards). Run it only on a disposable VM, and pass -yes to confirm", len(scenarios))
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
		fmt.Fprintf(os.Stderr, "judge model: %s / %s\n", judge.Name(), judge.Model())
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
		HealthCheck: *health,
		// Each diagnosis sees only kernel messages from its own scenario.
		BeforeScenario: func(t time.Time) { cf.env.LogSince = t },
	}, scenarios)

	header := fmt.Sprintf("| Item | Value |\n| --- | --- |\n| Time | %s |\n| Host | %s |\n| Kernel | %s |\n| Diagnosis model | %s |\n| Flags | max-turns %d, max-duration %ds, repeat %d |",
		start.Format("2006-01-02 15:04"), meta.Host, meta.Kernel, meta.Model, *cf.maxTurns, *cf.maxDur, *repeat)
	if judge != nil {
		header += fmt.Sprintf("\n| Judge model | %s / %s (pass at ≥ %d) |", judge.Name(), judge.Model(), eval.JudgePass)
	}
	if *health {
		header += "\n| Mode | health check: no symptom or PID given |"
	}
	if *baseline != "" {
		header += "\n| Baseline | " + *baseline + " |"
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
	fmt.Fprintf(os.Stderr, "\nPassed %d / %d in %s. Summary: %s\n", pass, ran, time.Since(start).Round(time.Second), path)
	if runErr != nil {
		return fmt.Errorf("eval aborted: %w (results so far are in %s)", runErr, *out)
	}
	if base != nil {
		if reg := eval.Regressions(results, base); len(reg) > 0 {
			return fmt.Errorf("regressions against the baseline: %s", strings.Join(reg, ", "))
		}
	}
	if pass < ran {
		return fmt.Errorf("%d scenario runs failed", ran-pass)
	}
	for _, r := range results {
		if r.Status == "error" {
			return fmt.Errorf("a scenario run errored (%s); results are incomplete", r.Reason)
		}
	}
	return nil
}
