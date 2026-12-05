// Package tools implements the fixed set of read-only diagnostic commands the
// agent may run. The model only chooses a tool and a few bounded integer
// parameters; it never supplies command text.
package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Input holds every parameter any tool accepts. Which ones a tool honours is
// declared by its Params.
type Input struct {
	PID      int `json:"pid,omitempty"`
	Duration int `json:"duration,omitempty"`
	TopN     int `json:"top_n,omitempty"`
}

// ParamSet declares the parameters a tool accepts.
type ParamSet uint8

const (
	PIDOptional ParamSet = 1 << iota
	PIDRequired
	Duration
	TopN
)

// Tool is one diagnostic capability exposed to the model.
type Tool struct {
	Name        string
	Description string
	Params      ParamSet
	NeedsRoot   bool
	BPF         bool // uses eBPF (bcc / bpftrace)
	// HeadFrac controls truncation: the fraction of the output budget kept
	// from the start (the rest comes from the end). Default 0.5.
	HeadFrac float64
	// LongWindow marks cheap counter-sampling tools that may run longer than
	// MaxDuration (up to MaxLongDuration), for catching intermittent events.
	LongWindow bool
	Run        func(ctx context.Context, e *Env, in Input) (string, error)
}

// Env is the execution environment shared by all tools.
type Env struct {
	Runner      Runner
	ProcRoot    string // default "/proc"
	SysRoot     string // default "/sys"
	OS          string // default runtime.GOOS
	MaxOutput   int    // bytes of output returned to the model per call
	MaxDuration int    // upper bound for the duration parameter, seconds
	// MaxLongDuration is the bound for LongWindow tools (counter sampling).
	MaxLongDuration int
	// LogSince, when set, hides kernel log lines older than this time
	// (perfdiag eval uses it so one scenario's messages do not leak into the next).
	LogSince time.Time
	IsRoot   func() bool
}

// NewEnv returns an Env for the local host.
func NewEnv() *Env {
	return &Env{
		Runner:          ExecRunner{},
		ProcRoot:        "/proc",
		SysRoot:         "/sys",
		OS:              runtime.GOOS,
		MaxOutput:       8000,
		MaxDuration:     30,
		MaxLongDuration: 120,
		IsRoot:          func() bool { return os.Geteuid() == 0 },
	}
}

// Result is what a tool call returns to the agent.
type Result struct {
	Output  string
	IsError bool
	Elapsed time.Duration
}

// Registry holds the enabled tools.
type Registry struct {
	env   *Env
	tools map[string]*Tool
	order []string
}

// Options filters the catalog.
type Options struct {
	DisableBPF bool
}

// NewRegistry builds a registry from the built-in catalog.
func NewRegistry(env *Env, opt Options) *Registry {
	r := &Registry{env: env, tools: map[string]*Tool{}}
	for _, t := range catalog() {
		if opt.DisableBPF && t.BPF {
			continue
		}
		r.tools[t.Name] = t
		r.order = append(r.order, t.Name)
	}
	return r
}

// Tools returns the enabled tools in catalog order.
func (r *Registry) Tools() []*Tool {
	out := make([]*Tool, 0, len(r.order))
	for _, n := range r.order {
		out = append(out, r.tools[n])
	}
	return out
}

// Lookup returns a tool by name.
func (r *Registry) Lookup(name string) (*Tool, bool) {
	t, ok := r.tools[name]
	return t, ok
}

// Schema returns the JSON Schema "properties" and "required" for a tool.
func (r *Registry) Schema(t *Tool) (map[string]any, []string) {
	props := map[string]any{}
	var required []string
	if t.Params&(PIDOptional|PIDRequired) != 0 {
		desc := "Target process ID."
		if t.Params&PIDOptional != 0 {
			desc += " Omit to observe the whole system."
		}
		props["pid"] = map[string]any{"type": "integer", "minimum": 1, "description": desc}
		if t.Params&PIDRequired != 0 {
			required = append(required, "pid")
		}
	}
	if t.Params&Duration != 0 {
		props["duration"] = map[string]any{
			"type": "integer", "minimum": 1, "maximum": r.maxDuration(t),
			"description": fmt.Sprintf("Sampling/tracing window in seconds (1-%d, default 5).", r.maxDuration(t)),
		}
		if t.LongWindow {
			props["duration"].(map[string]any)["description"] = fmt.Sprintf("Sampling window in seconds (1-%d, default 5). "+
				"This tool only reads counters, so long windows are cheap: use 30-%d when the problem is intermittent.", r.maxDuration(t), r.maxDuration(t))
		}
	}
	if t.Params&TopN != 0 {
		props["top_n"] = map[string]any{
			"type": "integer", "minimum": 1, "maximum": 100,
			"description": "How many top entries to report (1-100, default 20).",
		}
	}
	return props, required
}

// Execute validates raw JSON input and runs the named tool. Failures that the
// model can react to (bad input, missing binary, not root, not Linux) come
// back as an error Result rather than a Go error.
func (r *Registry) Execute(ctx context.Context, name string, raw json.RawMessage) Result {
	start := time.Now()
	fail := func(format string, a ...any) Result {
		return Result{Output: fmt.Sprintf(format, a...), IsError: true, Elapsed: time.Since(start)}
	}
	t, ok := r.tools[name]
	if !ok {
		return fail("unknown tool %q", name)
	}
	in, err := r.validate(t, raw)
	if err != nil {
		return fail("invalid input for %s: %v", name, err)
	}
	if r.env.OS != "linux" {
		return fail("%s only runs on Linux (this host is %s)", name, r.env.OS)
	}
	if t.NeedsRoot && !r.env.IsRoot() {
		return fail("%s needs root (eBPF / kernel log access); re-run perfdiag with sudo", name)
	}
	out, err := t.Run(ctx, r.env, in)
	if err != nil {
		msg := err.Error()
		if errors.Is(err, ErrNotFound) {
			msg += ". " + installHint(name)
		}
		if out != "" {
			msg = out + "\n" + msg
		}
		return fail("%s", Truncate(msg, r.env.MaxOutput, 0.5))
	}
	head := t.HeadFrac
	if head == 0 {
		head = 0.5
	}
	return Result{Output: Truncate(out, r.env.MaxOutput, head), Elapsed: time.Since(start)}
}

// maxDuration is the duration bound for a tool.
func (r *Registry) maxDuration(t *Tool) int {
	if t.LongWindow {
		return max(r.env.MaxDuration, r.env.MaxLongDuration)
	}
	return r.env.MaxDuration
}

func (r *Registry) validate(t *Tool, raw json.RawMessage) (Input, error) {
	var in Input
	if len(bytes.TrimSpace(raw)) > 0 && string(bytes.TrimSpace(raw)) != "null" {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			return in, err
		}
	}
	if t.Params&(PIDOptional|PIDRequired) == 0 && in.PID != 0 {
		return in, errors.New("pid is not accepted by this tool")
	}
	if t.Params&Duration == 0 && in.Duration != 0 {
		return in, errors.New("duration is not accepted by this tool")
	}
	if t.Params&TopN == 0 && in.TopN != 0 {
		return in, errors.New("top_n is not accepted by this tool")
	}
	if t.Params&PIDRequired != 0 && in.PID == 0 {
		return in, errors.New("pid is required")
	}
	if in.PID < 0 {
		return in, errors.New("pid must be positive")
	}
	if in.PID > 0 && r.env.OS == "linux" {
		if _, err := os.Stat(filepath.Join(r.env.ProcRoot, strconv.Itoa(in.PID))); err != nil {
			return in, fmt.Errorf("process %d does not exist", in.PID)
		}
	}
	if t.Params&Duration != 0 {
		if in.Duration == 0 {
			in.Duration = 5
		}
		if limit := r.maxDuration(t); in.Duration < 1 || in.Duration > limit {
			return in, fmt.Errorf("duration must be between 1 and %d", limit)
		}
	}
	if t.Params&TopN != 0 {
		if in.TopN == 0 {
			in.TopN = 20
		}
		if in.TopN < 1 || in.TopN > 100 {
			return in, errors.New("top_n must be between 1 and 100")
		}
	}
	return in, nil
}

var hints = map[string]string{
	"vmstat": "procps", "free_memory": "procps", "system_overview": "procps",
	"mpstat": "sysstat", "pidstat": "sysstat", "iostat": "sysstat", "net_dev": "sysstat", "tcp_stats": "sysstat and iproute2",
	"runqlat":        "bcc tools (Debian/Ubuntu: bpfcc-tools; RHEL/Fedora: bcc-tools)",
	"biolatency":     "bcc tools (Debian/Ubuntu: bpfcc-tools; RHEL/Fedora: bcc-tools)",
	"cpu_profile":    "bcc tools (Debian/Ubuntu: bpfcc-tools; RHEL/Fedora: bcc-tools)",
	"offcpu_profile": "bcc tools (Debian/Ubuntu: bpfcc-tools; RHEL/Fedora: bcc-tools)",
	"tcp_retrans":    "bcc tools (Debian/Ubuntu: bpfcc-tools; RHEL/Fedora: bcc-tools)",
	"syscall_count":  "bpftrace",
}

func installHint(tool string) string {
	if p, ok := hints[tool]; ok {
		return "Install " + p + " on the host, or use another tool."
	}
	return "Use another tool."
}

// Names lists tool names, sorted, for help output.
func (r *Registry) Names() []string {
	n := append([]string(nil), r.order...)
	sort.Strings(n)
	return n
}

// formatCmd renders a command result for the model: a header line, stdout,
// and stderr when it carries something useful.
func formatCmd(res CmdResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "$ %s %s  (exit=%d, %.1fs", filepath.Base(res.Path), strings.Join(res.Args, " "), res.ExitCode, res.Elapsed.Seconds())
	if res.Interrupted {
		b.WriteString(", stopped by SIGINT as planned")
	}
	if res.TimedOut {
		b.WriteString(", KILLED: timeout")
	}
	b.WriteString(")\n")
	b.WriteString(res.Stdout)
	if !strings.HasSuffix(res.Stdout, "\n") && res.Stdout != "" {
		b.WriteByte('\n')
	}
	if se := strings.TrimSpace(res.Stderr); se != "" && (res.ExitCode != 0 || len(se) < 600) {
		b.WriteString("[stderr]\n")
		b.WriteString(Truncate(se, 1500, 0.3))
		b.WriteByte('\n')
	}
	return b.String()
}
