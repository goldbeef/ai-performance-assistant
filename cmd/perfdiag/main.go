// Command perfdiag is an AI performance diagnosis assistant: describe a
// symptom, and a Claude agent runs read-only Linux/eBPF diagnostic tools on
// this host and writes a Markdown report.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"

	"github.com/goldbeef/ai-performance-assistant/internal/agent"
	"github.com/goldbeef/ai-performance-assistant/internal/llm"
	"github.com/goldbeef/ai-performance-assistant/internal/llm/anthropicllm"
	"github.com/goldbeef/ai-performance-assistant/internal/llm/openaillm"
	"github.com/goldbeef/ai-performance-assistant/internal/report"
	"github.com/goldbeef/ai-performance-assistant/internal/tools"
)

var version = "dev"

const usage = `perfdiag — AI performance diagnosis assistant (eBPF + LLM)

Usage:
  perfdiag [diagnose] [flags] "symptom"     run a diagnosis and write a Markdown report
  perfdiag [diagnose] [flags]               no symptom: health-check mode, check everything and report anomalies
  perfdiag watch [flags] ["symptom"]        monitor continuously and diagnose automatically when an anomaly appears
  perfdiag eval -yes [-run regexp]          inject fault scenarios on a disposable VM and score the diagnoses (regression test)
  perfdiag tools list                       list the built-in diagnostic tools
  perfdiag tools run <name> ['{"pid":1}']   run a single tool directly, without the model
  perfdiag version

Examples:
  sudo -E perfdiag "order service P99 jumps from 20ms to 300ms, CPU is low" -pid 4321
  echo "disk writes are slow" | sudo -E perfdiag -
  sudo -E perfdiag diagnose -pid 4321                # health check, focus on process 4321
  sudo -E perfdiag -i "API calls time out now and then"     # ask follow-up questions after the report
  sudo -E perfdiag watch "API calls time out now and then"  # monitor and diagnose automatically on anomalies

Run "perfdiag diagnose -h" for diagnosis flags.
Model backends (-provider, default auto):
  anthropic  Claude: ant auth login, or set ANTHROPIC_API_KEY
  openai     OpenAI or a compatible API: set OPENAI_API_KEY, optionally OPENAI_BASE_URL / OPENAI_MODEL
  auto       openai when only OPENAI_API_KEY is set, otherwise anthropic
`

func main() {
	args := os.Args[1:]
	var err error
	if len(args) == 0 {
		// No arguments: proactive health check.
		if err = runDiagnose(nil); err != nil {
			fmt.Fprintln(os.Stderr, "perfdiag:", err)
			os.Exit(1)
		}
		return
	}
	switch args[0] {
	case "diagnose":
		err = runDiagnose(args[1:])
	case "tools":
		err = runTools(args[1:])
	case "watch":
		err = runWatch(args[1:])
	case "eval":
		err = runEval(args[1:])
	case "version", "--version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		err = runDiagnose(args)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "perfdiag:", err)
		os.Exit(1)
	}
}

func runDiagnose(args []string) error {
	fs := flag.NewFlagSet("diagnose", flag.ContinueOnError)
	pid := fs.Int("pid", 0, "PID of the suspected process")
	extra := fs.String("context", "", "extra context, e.g. service type, recent changes, numbers from dashboards")
	cf := addCommonFlags(fs)
	out := fs.String("o", "", "report path (default perfdiag-report-<time>.md; \"-\" for stdout)")
	timeout := fs.Duration("timeout", 20*time.Minute, "timeout for the diagnosis and for each follow-up")
	interactive := fs.Bool("i", false, "interactive: after the report, keep asking follow-up questions in the same conversation")
	followUpTurns := fs.Int("follow-up-turns", 6, "model turn limit per follow-up in interactive mode")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: perfdiag diagnose [flags] [\"symptom\"]   (- reads the symptom from stdin; no symptom runs a health check)")
		fs.PrintDefaults()
	}
	// Allow flags after the symptom: perfdiag "slow" -pid 1
	symptom, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if symptom == "-" {
		if *interactive {
			return errors.New("-i reads follow-ups from the terminal and cannot be combined with reading the symptom from stdin (-)")
		}
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
		symptom = string(b)
	}
	if strings.TrimSpace(symptom) == "" {
		symptom = ""
		fmt.Fprintln(os.Stderr, "No symptom given: running a health check of CPU, memory, disk and network.")
	}

	ag, meta, err := cf.build(*followUpTurns)
	if err != nil {
		return err
	}
	meta.Symptom, meta.PID = symptom, *pid

	// Initial diagnosis. Ctrl-C or the timeout ends this phase only.
	ctx, done := phaseContext(*timeout)
	sess, runErr := ag.Start(ctx, agent.Request{Symptom: symptom, PID: *pid, Context: *extra})
	done()
	res := sess.Result
	if runErr != nil && len(res.Calls) == 0 {
		return explain(runErr)
	}
	if runErr != nil {
		// Keep the evidence gathered so far.
		res.Incomplete = true
		fmt.Fprintln(os.Stderr, "perfdiag: diagnosis interrupted:", explain(runErr))
	}

	path := *out
	if path == "" {
		path = "perfdiag-report-" + res.Started.Format("20060102-150405") + ".md"
	}
	save := func() error {
		if path == "-" {
			return nil // printed once at the end
		}
		return os.WriteFile(path, []byte(report.Render(meta, res)), 0o644)
	}
	if err := save(); err != nil {
		return err
	}
	if path != "-" {
		fmt.Fprintf(os.Stderr, "\nReport written to %s (%d turns, %d tool calls, %s)\n",
			path, res.Turns, len(res.Calls), res.Finished.Sub(res.Started).Round(time.Second))
		if res.Report != "" {
			fmt.Fprintln(os.Stderr)
			fmt.Println(res.Report)
		}
	}

	// Any failure after evidence was gathered (network blip, Ctrl-C, timeout)
	// can be resumed in the same conversation; a refusal cannot.
	if *interactive && !errors.Is(runErr, agent.ErrRefused) {
		if runErr != nil {
			fmt.Fprintln(os.Stderr, "\nThe diagnosis did not finish, but the evidence collected so far is kept in the conversation. Type \"continue\" to let the model resume and write the report.")
		}
		runErr = nil
		if err := followUpLoop(sess, *timeout, save); err != nil {
			return err
		}
		if path != "-" && len(res.FollowUps) > 0 {
			fmt.Fprintf(os.Stderr, "\nReport updated: %s (%d follow-ups)\n", path, len(res.FollowUps))
		}
	}
	if path == "-" {
		fmt.Print(report.Render(meta, res))
	}
	return runErr
}

// phaseContext returns a context for one diagnosis phase (the initial run or
// one follow-up) that ends on Ctrl-C/SIGTERM or after timeout. Outside a
// phase the default signal behaviour applies, so Ctrl-C at the prompt exits.
func phaseContext(timeout time.Duration) (context.Context, func()) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	return ctx, func() { cancel(); stop() }
}

// followUpLoop reads questions from stdin until an empty line, "exit" or
// EOF, answering each in the same conversation and re-saving the report.
func followUpLoop(sess *agent.Session, timeout time.Duration, save func() error) error {
	fmt.Fprintln(os.Stderr, "\nFollow-up mode: type a question, or press Enter / type exit to quit. Ctrl-C interrupts only the current follow-up.")
	// When questions are piped in, nothing echoes them; print them so the
	// transcript stays readable.
	fi, _ := os.Stdin.Stat()
	echo := fi == nil || fi.Mode()&os.ModeCharDevice == 0
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for {
		fmt.Fprint(os.Stderr, "\nfollow-up> ")
		if !sc.Scan() {
			fmt.Fprintln(os.Stderr)
			return sc.Err()
		}
		q := strings.TrimSpace(sc.Text())
		if echo {
			fmt.Fprintln(os.Stderr, q)
		}
		switch strings.ToLower(q) {
		case "", "exit", "quit", "q":
			return nil
		}
		ctx, done := phaseContext(timeout)
		fu, err := sess.FollowUp(ctx, q)
		done()
		if err != nil {
			if agent.IsInterrupted(err) {
				fmt.Fprintln(os.Stderr, "\n(follow-up interrupted; you can ask another question)")
			} else {
				fmt.Fprintln(os.Stderr, "perfdiag: follow-up failed:", explain(err))
			}
		}
		if fu.Answer != "" {
			fmt.Fprintln(os.Stderr)
			fmt.Println(fu.Answer)
		}
		if err := save(); err != nil {
			return err
		}
	}
}

// parseInterleaved parses flags that may appear before or after positional
// arguments and returns the positionals joined by spaces.
func parseInterleaved(fs *flag.FlagSet, args []string) (string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return "", err
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
	return strings.Join(pos, " "), nil
}

func newProvider(name, model, baseURL, effort string) (llm.Provider, error) {
	if name == "auto" {
		name = "anthropic"
		if os.Getenv("OPENAI_API_KEY") != "" && os.Getenv("ANTHROPIC_API_KEY") == "" {
			name = "openai"
		}
	}
	switch name {
	case "anthropic":
		return anthropicllm.New(anthropic.NewClient(), model, effort), nil
	case "openai":
		key := os.Getenv("OPENAI_API_KEY")
		if baseURL == "" {
			baseURL = os.Getenv("OPENAI_BASE_URL")
		}
		if model == "" {
			model = os.Getenv("OPENAI_MODEL")
		}
		if key == "" && (baseURL == "" || strings.HasPrefix(baseURL, openaillm.DefaultBaseURL)) {
			return nil, errors.New("the openai backend needs OPENAI_API_KEY")
		}
		return openaillm.New(openaillm.Config{APIKey: key, BaseURL: baseURL, Model: model, ReasoningEffort: effort}), nil
	}
	return nil, fmt.Errorf("unknown -provider %q (auto | anthropic | openai)", name)
}

func explain(err error) error {
	var apiErr *anthropic.Error
	if errors.As(err, &apiErr) {
		switch apiErr.StatusCode {
		case 401, 403:
			return fmt.Errorf("%w\nauthentication failed: run `ant auth login` or set ANTHROPIC_API_KEY", err)
		case 429:
			return fmt.Errorf("%w\nrate limited; try again later", err)
		}
	}
	var oaErr *openaillm.StatusError
	if errors.As(err, &oaErr) {
		switch oaErr.StatusCode {
		case 401, 403:
			return fmt.Errorf("%w\nauthentication failed: check OPENAI_API_KEY / OPENAI_BASE_URL", err)
		case 404:
			return fmt.Errorf("%w\nmodel or endpoint not found: check -model / -base-url", err)
		case 400:
			return fmt.Errorf("%w\nif reasoning_effort is not supported, drop -effort and retry", err)
		case 429:
			return fmt.Errorf("%w\nrate limited or out of credits; try again later", err)
		}
	}
	if errors.Is(err, agent.ErrRefused) {
		return fmt.Errorf("%w: try describing the problem differently", err)
	}
	return err
}

func runTools(args []string) error {
	env := tools.NewEnv()
	reg := tools.NewRegistry(env, tools.Options{})
	if len(args) == 0 || args[0] == "list" {
		for _, t := range reg.Tools() {
			flags := []string{}
			if t.BPF {
				flags = append(flags, "eBPF")
			}
			if t.NeedsRoot {
				flags = append(flags, "root")
			}
			props, req := reg.Schema(t)
			params := []string{}
			for _, k := range []string{"pid", "duration", "top_n"} {
				if _, ok := props[k]; ok {
					if contains(req, k) {
						k += "*"
					}
					params = append(params, k)
				}
			}
			fmt.Printf("%-16s [%s] params(%s)\n    %s\n", t.Name, strings.Join(flags, ","), strings.Join(params, ","), t.Description)
		}
		return nil
	}
	if args[0] != "run" || len(args) < 2 {
		return errors.New(`usage: perfdiag tools run <name> ['{"duration":5}']`)
	}
	raw := json.RawMessage("{}")
	if len(args) > 2 {
		raw = json.RawMessage(args[2])
	}
	r := reg.Execute(context.Background(), args[1], raw)
	fmt.Print(r.Output)
	if !strings.HasSuffix(r.Output, "\n") {
		fmt.Println()
	}
	fmt.Fprintf(os.Stderr, "(%.1fs)\n", r.Elapsed.Seconds())
	if r.IsError {
		os.Exit(1)
	}
	return nil
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// commonFlags are the model and tool settings shared by diagnose and watch.
type commonFlags struct {
	providerName, model, baseURL, effort *string
	maxTurns, maxDur, maxLongDur, maxOut *int
	noBPF, verbose                       *bool
	env                                  *tools.Env // set by build
}

func addCommonFlags(fs *flag.FlagSet) *commonFlags {
	return &commonFlags{
		providerName: fs.String("provider", "auto", "model backend: auto | anthropic | openai"),
		model:        fs.String("model", "", "model ID (default anthropic: "+anthropicllm.DefaultModel+"; openai: $OPENAI_MODEL or "+openaillm.DefaultModel+")"),
		baseURL:      fs.String("base-url", "", "API base URL for the openai backend (default $OPENAI_BASE_URL or "+openaillm.DefaultBaseURL+")"),
		effort:       fs.String("effort", "", "reasoning effort. anthropic: low…max, default high; openai: sent as reasoning_effort, not sent by default"),
		maxTurns:     fs.Int("max-turns", 15, "model turn limit (including the final report turn)"),
		maxDur:       fs.Int("max-duration", 30, "maximum sampling window per tool (seconds)"),
		maxLongDur:   fs.Int("max-long-duration", 120, "maximum sampling window for counter-only tools such as net_drops (seconds), for intermittent problems"),
		maxOut:       fs.Int("max-output", 8000, "maximum bytes of one tool output returned to the model"),
		noBPF:        fs.Bool("no-bpf", false, "disable eBPF tools (bcc / bpftrace)"),
		verbose:      fs.Bool("v", false, "print the model's thinking summaries and intermediate notes"),
	}
}

// build checks the environment and creates the agent and report metadata.
func (c *commonFlags) build(followUpTurns int) (*agent.Agent, report.Meta, error) {
	if runtime.GOOS != "linux" {
		fmt.Fprintf(os.Stderr, "⚠️  This system is %s; the diagnostic tools only work on Linux, so every tool call will fail.\n", runtime.GOOS)
	} else if os.Geteuid() != 0 && !*c.noBPF {
		fmt.Fprintln(os.Stderr, "⚠️  Not running as root: eBPF tools and dmesg are unavailable. Use sudo -E perfdiag ... or pass -no-bpf.")
	}
	env := tools.NewEnv()
	env.MaxDuration = *c.maxDur
	env.MaxLongDuration = *c.maxLongDur
	env.MaxOutput = *c.maxOut
	c.env = env
	reg := tools.NewRegistry(env, tools.Options{DisableBPF: *c.noBPF})

	provider, err := newProvider(*c.providerName, *c.model, *c.baseURL, *c.effort)
	if err != nil {
		return nil, report.Meta{}, err
	}
	fmt.Fprintf(os.Stderr, "model: %s / %s\n", provider.Name(), provider.Model())
	ag := agent.New(provider, reg, agent.Config{
		MaxTurns:      *c.maxTurns,
		FollowUpTurns: followUpTurns,
		Verbose:       *c.verbose,
		Progress:      os.Stderr,
	})
	host, _ := os.Hostname()
	kernel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return ag, report.Meta{Host: host, Kernel: strings.TrimSpace(string(kernel)), Model: provider.Name() + " / " + provider.Model()}, nil
}
