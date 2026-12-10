package eval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/goldbeef/ai-performance-assistant/internal/agent"
	"github.com/goldbeef/ai-performance-assistant/internal/llm"
	"github.com/goldbeef/ai-performance-assistant/internal/report"
)

// Config controls a run.
type Config struct {
	OutDir   string
	Repeat   int
	Timeout  time.Duration // per diagnosis
	Pause    time.Duration // between scenarios, to let the host settle
	Diagnose func(ctx context.Context, req agent.Request) (*agent.Result, error)
	Judge    llm.Provider // nil: keyword and tool checks only
	Meta     report.Meta
	Log      io.Writer
	// BeforeScenario is called with the time a scenario starts, before its
	// setup (perfdiag uses it to hide older kernel log lines).
	BeforeScenario func(start time.Time)
	// SettleMax bounds the wait for the host to calm down between scenarios
	// (PSI avg60 and load average left over by the previous fault); 0 skips it.
	SettleMax time.Duration
	// ProcRoot is /proc; tests replace it.
	ProcRoot string
	// Shell runs scenario scripts; tests replace it.
	Shell string
	// HealthCheck diagnoses without the scenario's symptom or PID, as
	// "perfdiag" with no arguments would; grading is unchanged.
	HealthCheck bool
}

// Result is one scenario run.
type Result struct {
	Scenario  string   `json:"scenario"`
	Run       int      `json:"run"`
	Status    string   `json:"status"` // pass, fail, skip, error
	Reason    string   `json:"reason,omitempty"`
	Keywords  []bool   `json:"keywords"`
	Missing   []string `json:"missing,omitempty"`
	ToolsOK   bool     `json:"tools_ok"`
	Tools     []string `json:"tools_called"`
	Judge     int      `json:"judge"` // 0-10, -1 = not judged
	Verdict   string   `json:"verdict,omitempty"`
	JudgeNote string   `json:"judge_note,omitempty"`
	Turns     int      `json:"turns"`
	Calls     int      `json:"calls"`
	Seconds   float64  `json:"seconds"`
	Tokens    int64    `json:"tokens"`
	Report    string   `json:"report_file,omitempty"`
}

// JudgePass is the minimum judge score for a pass.
const JudgePass = 7

func (c *Config) logf(f string, a ...any) {
	if c.Log != nil {
		fmt.Fprintf(c.Log, "[eval %s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(f, a...))
	}
}

// Run executes the scenarios in order and returns their results. Teardown
// always runs, including when ctx is cancelled.
func Run(ctx context.Context, cfg Config, scenarios []Scenario) ([]Result, error) {
	if cfg.Repeat < 1 {
		cfg.Repeat = 1
	}
	if cfg.Shell == "" {
		cfg.Shell = "bash"
	}
	if err := os.MkdirAll(cfg.OutDir, 0o755); err != nil {
		return nil, err
	}
	var results []Result
	apiErrors := 0 // consecutive runs that failed before any tool call
	for i, sc := range scenarios {
		for r := 1; r <= cfg.Repeat; r++ {
			if ctx.Err() != nil {
				return results, ctx.Err()
			}
			if (i > 0 || r > 1) && cfg.Pause > 0 {
				select {
				case <-ctx.Done():
					return results, ctx.Err()
				case <-time.After(cfg.Pause):
				}
			}
			if cfg.SettleMax > 0 {
				if waited, quiet := settle(ctx, cfg.ProcRoot, cfg.SettleMax); !quiet {
					cfg.logf("host still busy after %s (PSI avg60 or load high); starting %s anyway", waited.Round(time.Second), sc.Name)
				} else if waited >= 5*time.Second {
					cfg.logf("waited %s for the host to settle", waited.Round(time.Second))
				}
			}
			if cfg.BeforeScenario != nil {
				cfg.BeforeScenario(time.Now())
			}
			res := runOne(ctx, cfg, sc, r)
			results = append(results, res)
			cfg.logf("%-18s run %d: %s %s", sc.Name, r, strings.ToUpper(res.Status), res.Reason)
			_ = writeResults(cfg.OutDir, results) // keep partial results on disk
			if res.Status == "error" && strings.HasPrefix(res.Reason, "diagnosis failed before any tool call") {
				if apiErrors++; apiErrors >= 2 {
					return results, fmt.Errorf("two diagnoses in a row failed before calling any tool (%s); check the model API key, quota and network", res.Reason)
				}
			} else {
				apiErrors = 0
			}
		}
	}
	return results, nil
}

// waitReady waits until setup creates file, gives up after limit, and fails
// early if setup exits or ctx is cancelled.
func waitReady(ctx context.Context, file string, limit time.Duration, setupDone chan error) error {
	deadline := time.After(limit)
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(file); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("interrupted")
		case err := <-setupDone:
			setupDone <- err // for killGroup
			return fmt.Errorf("setup exited before signalling ready (%v)", err)
		case <-deadline:
			return fmt.Errorf("setup did not signal ready within %s", limit)
		case <-tick.C:
		}
	}
}

func runOne(ctx context.Context, cfg Config, sc Scenario, run int) (res Result) {
	res = Result{Scenario: sc.Name, Run: run, Judge: -1}
	for _, cmd := range sc.Requires {
		if _, err := exec.LookPath(cmd); err != nil {
			res.Status, res.Reason = "skip", "missing "+cmd
			return res
		}
	}
	script, err := os.CreateTemp("", "pd-eval-*.sh")
	if err != nil {
		res.Status, res.Reason = "error", err.Error()
		return res
	}
	defer os.Remove(script.Name())
	script.WriteString(sc.Script)
	script.Close()

	logPath := filepath.Join(cfg.OutDir, fmt.Sprintf("%s-%d.setup.log", sc.Name, run))
	logf, _ := os.Create(logPath)
	if logf != nil {
		defer logf.Close()
	}

	// READY_FILE: where setup signals that its fault is running ("# ready:").
	readyFile := script.Name() + ".ready"
	defer os.Remove(readyFile)

	cfg.logf("%-18s run %d: setup (%s)", sc.Name, run, sc.Description)
	setup := exec.Command(cfg.Shell, "-c", `source "$1"; setup`, "pd-eval", script.Name())
	setup.Env = append(os.Environ(), "READY_FILE="+readyFile)
	setup.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if logf != nil {
		setup.Stdout, setup.Stderr = logf, logf
	}
	setupDone := make(chan error, 1)
	if err := setup.Start(); err != nil {
		res.Status, res.Reason = "error", "setup: "+err.Error()
		return res
	}
	go func() { setupDone <- setup.Wait() }()

	defer func() {
		killGroup(setup.Process.Pid, setupDone)
		tctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		td := exec.CommandContext(tctx, cfg.Shell, "-c", `source "$1"; teardown`, "pd-eval", script.Name())
		if logf != nil {
			td.Stdout, td.Stderr = logf, logf
		}
		if err := td.Run(); err != nil {
			cfg.logf("%-18s run %d: teardown failed: %v (see %s)", sc.Name, run, err, logPath)
			if res.Status == "pass" {
				res.Status, res.Reason = "error", "teardown failed: "+err.Error()
			}
		}
	}()

	if sc.Ready > 0 {
		cfg.logf("%-18s run %d: waiting for setup to signal ready (up to %s)", sc.Name, run, sc.Ready)
		start := time.Now()
		if err := waitReady(ctx, readyFile, sc.Ready, setupDone); err != nil {
			res.Status, res.Reason = "error", fmt.Sprintf("%v; see %s", err, logPath)
			return res
		}
		cfg.logf("%-18s run %d: setup ready after %s", sc.Name, run, time.Since(start).Round(time.Second))
	}

	select {
	case <-ctx.Done():
		res.Status, res.Reason = "error", "interrupted"
		return res
	case err := <-setupDone:
		setupDone <- err // for killGroup
		res.Status, res.Reason = "error", fmt.Sprintf("setup exited early (%v); see %s", err, logPath)
		return res
	case <-time.After(sc.Warmup):
	}

	vals := map[string]string{}
	pid := 0
	if sc.PIDPattern != "" {
		out, err := exec.Command("pgrep", "-n", "-f", sc.PIDPattern).Output()
		pid, _ = strconv.Atoi(strings.TrimSpace(string(out)))
		if err != nil || pid == 0 {
			res.Status, res.Reason = "error", fmt.Sprintf("no process matches pid pattern %q", sc.PIDPattern)
			return res
		}
		vals["pid"] = strconv.Itoa(pid)
	}
	for _, name := range sc.Placeholders() {
		if _, ok := vals[name]; ok {
			continue
		}
		out, err := exec.Command(cfg.Shell, "-c", `source "$1"; `+name, "pd-eval", script.Name()).Output()
		if err != nil {
			res.Status, res.Reason = "error", fmt.Sprintf("placeholder {%s}: %v", name, err)
			return res
		}
		vals[name] = strings.TrimSpace(string(out))
	}
	symptom := Fill(sc.Symptom, vals)
	rootCause := Fill(sc.RootCause, vals)
	if cfg.HealthCheck {
		symptom, pid = "", 0
	}

	cfg.logf("%-18s run %d: diagnosing: %q", sc.Name, run, symptom)
	dctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	ar, derr := cfg.Diagnose(dctx, agent.Request{Symptom: symptom, PID: pid})
	cancel()
	// Failing before any tool ran is an infrastructure problem (API key,
	// quota, network), not a wrong diagnosis: record it as an error.
	if ar == nil || (derr != nil && len(ar.Calls) == 0) {
		res.Status, res.Reason = "error", fmt.Sprintf("diagnosis failed before any tool call: %v", derr)
		return res
	}
	if derr != nil {
		ar.Incomplete = true
	}
	res.Turns, res.Calls = ar.Turns, len(ar.Calls)
	res.Seconds = ar.Finished.Sub(ar.Started).Seconds()
	res.Tokens = ar.Usage.Input + ar.Usage.Output

	meta := cfg.Meta
	meta.Symptom, meta.PID = symptom, pid
	res.Report = fmt.Sprintf("%s-%d.md", sc.Name, run)
	_ = os.WriteFile(filepath.Join(cfg.OutDir, res.Report), []byte(report.Render(meta, ar)), 0o644)

	score(&res, sc, ar)
	if cfg.Judge != nil && strings.TrimSpace(ar.Report) != "" {
		jctx, jcancel := context.WithTimeout(ctx, 3*time.Minute)
		j, err := judge(jctx, cfg.Judge, symptom, rootCause, ar.Report)
		jcancel()
		if err != nil {
			res.JudgeNote = "judge failed: " + err.Error()
		} else {
			res.Judge, res.Verdict, res.JudgeNote = j.Score, j.Verdict, j.Reason
		}
	}
	finish(&res, derr, cfg.Judge != nil)
	return res
}

// killGroup ends setup and everything it started.
func killGroup(pid int, done chan error) {
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		<-done
	}
	// Children that left the group (setsid) are the scenario's teardown's job.
	_ = syscall.Kill(-pid, syscall.SIGKILL)
}

// score fills the keyword and tool checks.
func score(res *Result, sc Scenario, ar *agent.Result) {
	text := ar.Report
	res.Keywords = make([]bool, len(sc.Expect))
	for i, re := range sc.Expect {
		res.Keywords[i] = re.MatchString(text)
		if !res.Keywords[i] {
			res.Missing = append(res.Missing, sc.ExpectRaw[i])
		}
	}
	seen := map[string]bool{}
	for _, c := range ar.Calls {
		if !seen[c.Name] {
			seen[c.Name] = true
			res.Tools = append(res.Tools, c.Name)
		}
	}
	res.ToolsOK = len(sc.Tools) == 0
	for _, t := range sc.Tools {
		if seen[t] {
			res.ToolsOK = true
		}
	}
}

// finish decides pass/fail.
func finish(res *Result, derr error, judged bool) {
	var why []string
	if derr != nil {
		why = append(why, "diagnosis incomplete: "+derr.Error())
	}
	if len(res.Missing) > 0 {
		why = append(why, "missing keywords: "+strings.Join(res.Missing, "; "))
	}
	if !res.ToolsOK {
		why = append(why, "expected tool not called")
	}
	if judged {
		switch {
		case res.Judge < 0:
			why = append(why, res.JudgeNote)
		case res.Judge < JudgePass:
			why = append(why, fmt.Sprintf("judge %d/10", res.Judge))
		}
	}
	if len(why) == 0 {
		res.Status = "pass"
		return
	}
	res.Status, res.Reason = "fail", strings.Join(why, "; ")
}

type judgement struct {
	Score   int    `json:"score"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
}

const judgeSystem = `You grade a Linux performance diagnosis report against the fault that was actually injected on the host. Grade only whether the report identifies the real root cause, with evidence, and gives actionable advice; ignore style and language (reports may be in Chinese).

Scale:
9-10: names the injected root cause and the specific culprit (process, port, rule, setting) with supporting evidence.
7-8: correct root cause, but vague on the culprit or missing a key detail.
4-6: right direction or lists the cause among several without committing; or correct but with a significant wrong claim.
0-3: wrong root cause, misses the fault, or (when nothing was injected) invents a problem.

Reply with JSON only: {"score": <0-10>, "verdict": "correct|partial|wrong", "reason": "<one sentence>"}`

var jsonObjRe = regexp.MustCompile(`(?s)\{.*\}`)

func judge(ctx context.Context, p llm.Provider, symptom, rootCause, reportText string) (judgement, error) {
	if symptom == "" {
		symptom = "(none: health-check mode)"
	}
	user := fmt.Sprintf("Symptom given to the diagnoser:\n%s\n\nInjected fault (ground truth):\n%s\n\nReport to grade:\n<report>\n%s\n</report>", symptom, rootCause, reportText)
	turn, err := p.Start(judgeSystem, user, nil).Next(ctx, true)
	if err != nil {
		return judgement{}, err
	}
	return parseJudgement(turn.Text)
}

func parseJudgement(text string) (judgement, error) {
	var j judgement
	m := jsonObjRe.FindString(text)
	if m == "" {
		return j, fmt.Errorf("judge reply has no JSON: %.200q", text)
	}
	if err := json.Unmarshal([]byte(m), &j); err != nil {
		return j, fmt.Errorf("judge reply: %v", err)
	}
	if j.Score < 0 || j.Score > 10 {
		return j, fmt.Errorf("judge score %d out of range", j.Score)
	}
	return j, nil
}

func writeResults(dir string, results []Result) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(results); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "results.json"), buf.Bytes(), 0o644)
}

// LoadResults reads a results.json from an earlier run.
func LoadResults(path string) ([]Result, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r []Result
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(r) == 0 {
		return nil, errors.New(path + ": no results")
	}
	return r, nil
}

// settle waits until the previous scenario's effects have faded: PSI avg60
// below 10% for cpu, memory and io, and load1 below half the CPU count.
// avg60 and load1 are slow averages, so a fault that just stopped would
// otherwise still show up in the next scenario's triage.
func settle(ctx context.Context, procRoot string, maxWait time.Duration) (time.Duration, bool) {
	if procRoot == "" {
		procRoot = "/proc"
	}
	start := time.Now()
	for {
		if hostQuiet(procRoot) {
			return time.Since(start), true
		}
		if time.Since(start) >= maxWait {
			return time.Since(start), false
		}
		select {
		case <-ctx.Done():
			return time.Since(start), false
		case <-time.After(2 * time.Second):
		}
	}
}

func hostQuiet(procRoot string) bool {
	for _, res := range []string{"cpu", "memory", "io"} {
		data, err := os.ReadFile(filepath.Join(procRoot, "pressure", res))
		if err != nil {
			continue // no PSI: rely on load average
		}
		for _, f := range strings.Fields(strings.SplitN(string(data), "\n", 2)[0]) {
			if v, ok := strings.CutPrefix(f, "avg60="); ok {
				if x, _ := strconv.ParseFloat(v, 64); x >= 10 {
					return false
				}
			}
		}
	}
	data, err := os.ReadFile(filepath.Join(procRoot, "loadavg"))
	if err != nil {
		return true
	}
	f := strings.Fields(string(data))
	if len(f) == 0 {
		return true
	}
	load, _ := strconv.ParseFloat(f[0], 64)
	return load < float64(runtime.NumCPU())/2
}
