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

const usage = `perfdiag — AI 性能诊断助手（eBPF + Claude）

用法:
  perfdiag [diagnose] [flags] "现象描述"     运行诊断并生成 Markdown 报告
  perfdiag [diagnose] [flags]               不写描述：体检模式，全面检查并报告异常
  perfdiag watch [flags] ["现象描述"]       持续监控，异常出现时自动诊断（抓偶发问题）
  perfdiag eval -yes [-run 正则]             在一次性虚拟机上注入故障场景，给诊断结果打分（回归测试）
  perfdiag tools list                       列出内置诊断工具
  perfdiag tools run <name> ['{"pid":1}']   不经过模型，直接运行单个工具
  perfdiag version

示例:
  sudo -E perfdiag "订单服务 P99 从 20ms 抖到 300ms，CPU 不高" -pid 4321
  echo "磁盘写入很慢" | sudo -E perfdiag -
  sudo -E perfdiag diagnose -pid 4321           # 体检模式，重点看 4321 进程
  sudo -E perfdiag -i "接口偶尔超时"              # 报告写完后继续追问
  sudo -E perfdiag watch "接口偶尔超时"           # 后台监控，出现异常时自动诊断

运行 "perfdiag diagnose -h" 查看诊断参数。
模型后端（-provider，默认 auto）:
  anthropic  Claude：ant auth login，或设置 ANTHROPIC_API_KEY
  openai     OpenAI 或兼容接口：设置 OPENAI_API_KEY，可选 OPENAI_BASE_URL / OPENAI_MODEL
  auto       只设置了 OPENAI_API_KEY 时用 openai，否则用 anthropic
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
	pid := fs.Int("pid", 0, "怀疑的目标进程 PID")
	extra := fs.String("context", "", "额外背景，例如服务类型、最近变更、监控截图里的数字")
	cf := addCommonFlags(fs)
	out := fs.String("o", "", "报告输出路径（默认 perfdiag-report-<时间>.md，\"-\" 表示 stdout）")
	timeout := fs.Duration("timeout", 20*time.Minute, "首轮诊断和每次追问各自的超时")
	interactive := fs.Bool("i", false, "交互模式：报告写完后继续追问，在同一个对话里补充采样和回答")
	followUpTurns := fs.Int("follow-up-turns", 6, "交互模式下每次追问的模型轮次上限")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "用法: perfdiag diagnose [flags] [\"现象描述\"]   （描述为 - 时从 stdin 读取；不写描述则进入体检模式）")
		fs.PrintDefaults()
	}
	// Allow flags after the symptom: perfdiag "slow" -pid 1
	symptom, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if symptom == "-" {
		if *interactive {
			return errors.New("-i 需要从终端读取追问，不能同时用 - 从 stdin 读取现象描述")
		}
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
		symptom = string(b)
	}
	if strings.TrimSpace(symptom) == "" {
		symptom = ""
		fmt.Fprintln(os.Stderr, "未提供现象描述，进入体检模式：全面检查 CPU、内存、磁盘、网络并报告异常。")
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
		fmt.Fprintln(os.Stderr, "perfdiag: 诊断中断:", explain(runErr))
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
		fmt.Fprintf(os.Stderr, "\n报告已写入 %s（%d 轮，%d 次工具调用，%s）\n",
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
			fmt.Fprintln(os.Stderr, "\n诊断没有正常完成，但已采集的证据都保留在对话里。可以输入“继续”，让模型接着诊断并写出报告。")
		}
		runErr = nil
		if err := followUpLoop(sess, *timeout, save); err != nil {
			return err
		}
		if path != "-" && len(res.FollowUps) > 0 {
			fmt.Fprintf(os.Stderr, "\n报告已更新：%s（含 %d 次追问）\n", path, len(res.FollowUps))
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
	fmt.Fprintln(os.Stderr, "\n进入追问模式：输入问题继续追问，直接回车或输入 exit 退出。追问过程中按 Ctrl-C 只中断当前这次追问。")
	// When questions are piped in, nothing echoes them; print them so the
	// transcript stays readable.
	fi, _ := os.Stdin.Stat()
	echo := fi == nil || fi.Mode()&os.ModeCharDevice == 0
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for {
		fmt.Fprint(os.Stderr, "\n追问> ")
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
				fmt.Fprintln(os.Stderr, "\n（已中断这次追问，可以继续提问）")
			} else {
				fmt.Fprintln(os.Stderr, "perfdiag: 追问失败:", explain(err))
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
			return nil, errors.New("openai 后端需要设置 OPENAI_API_KEY")
		}
		return openaillm.New(openaillm.Config{APIKey: key, BaseURL: baseURL, Model: model, ReasoningEffort: effort}), nil
	}
	return nil, fmt.Errorf("未知的 -provider %q（可选 auto | anthropic | openai）", name)
}

func explain(err error) error {
	var apiErr *anthropic.Error
	if errors.As(err, &apiErr) {
		switch apiErr.StatusCode {
		case 401, 403:
			return fmt.Errorf("%w\n认证失败：运行 `ant auth login`，或设置 ANTHROPIC_API_KEY", err)
		case 429:
			return fmt.Errorf("%w\n触发限流，请稍后重试", err)
		}
	}
	var oaErr *openaillm.StatusError
	if errors.As(err, &oaErr) {
		switch oaErr.StatusCode {
		case 401, 403:
			return fmt.Errorf("%w\n认证失败：检查 OPENAI_API_KEY / OPENAI_BASE_URL", err)
		case 404:
			return fmt.Errorf("%w\n模型或地址不存在：检查 -model / -base-url", err)
		case 400:
			return fmt.Errorf("%w\n如果提示 reasoning_effort 不被支持，去掉 -effort 再试", err)
		case 429:
			return fmt.Errorf("%w\n触发限流或额度不足，请稍后重试", err)
		}
	}
	if errors.Is(err, agent.ErrRefused) {
		return fmt.Errorf("%w：请换一种方式描述问题", err)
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
		return errors.New(`用法: perfdiag tools run <name> ['{"duration":5}']`)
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
		providerName: fs.String("provider", "auto", "模型后端: auto | anthropic | openai"),
		model:        fs.String("model", "", "模型 ID（默认 anthropic: "+anthropicllm.DefaultModel+"；openai: $OPENAI_MODEL 或 "+openaillm.DefaultModel+"）"),
		baseURL:      fs.String("base-url", "", "openai 后端的 API 地址（默认 $OPENAI_BASE_URL 或 "+openaillm.DefaultBaseURL+"）"),
		effort:       fs.String("effort", "", "推理力度。anthropic: low…max，默认 high；openai: 作为 reasoning_effort 发送，默认不发送"),
		maxTurns:     fs.Int("max-turns", 15, "模型调用轮次上限（含最后写报告的一轮）"),
		maxDur:       fs.Int("max-duration", 30, "单个工具采样窗口上限（秒）"),
		maxLongDur:   fs.Int("max-long-duration", 120, "只读计数器的工具（如 net_drops）的采样窗口上限（秒），用于抓偶发问题"),
		maxOut:       fs.Int("max-output", 8000, "单次工具输出返回给模型的字节上限"),
		noBPF:        fs.Bool("no-bpf", false, "禁用 eBPF 工具（bcc / bpftrace）"),
		verbose:      fs.Bool("v", false, "打印模型的思考摘要和中间说明"),
	}
}

// build checks the environment and creates the agent and report metadata.
func (c *commonFlags) build(followUpTurns int) (*agent.Agent, report.Meta, error) {
	if runtime.GOOS != "linux" {
		fmt.Fprintf(os.Stderr, "⚠️  当前系统是 %s，诊断工具只能在 Linux 上运行，所有工具调用都会失败。\n", runtime.GOOS)
	} else if os.Geteuid() != 0 && !*c.noBPF {
		fmt.Fprintln(os.Stderr, "⚠️  非 root 运行：eBPF 工具和 dmesg 将不可用。建议 sudo -E perfdiag ...，或加 -no-bpf。")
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
	fmt.Fprintf(os.Stderr, "模型: %s / %s\n", provider.Name(), provider.Model())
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
