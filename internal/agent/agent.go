// Package agent runs the tool-use loop that drives a diagnosis. It is
// provider-neutral: the model behind it is an llm.Provider.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/goldbeef/ai-performance-assistant/internal/llm"
	"github.com/goldbeef/ai-performance-assistant/internal/tools"
)

// Config controls the agent loop.
type Config struct {
	MaxTurns int // model calls for the initial diagnosis, including the report turn
	// FollowUpTurns is the per-question budget in interactive mode.
	FollowUpTurns int
	// Parallel bounds how many tool calls from one turn run at once.
	Parallel int
	Verbose  bool
	Progress io.Writer // human-readable progress; nil disables
}

// Request is what the user asked to diagnose.
type Request struct {
	Symptom string
	PID     int
	Context string
}

// ToolCall records one tool execution for the report appendix.
type ToolCall struct {
	Round   int // 0 = initial diagnosis, n = follow-up n
	Turn    int
	Name    string
	Input   string
	Output  string
	IsError bool
	Elapsed time.Duration
}

// Usage accumulates token usage across turns.
type Usage = llm.Usage

// FollowUp is one question asked after the report, and its answer.
type FollowUp struct {
	Question   string
	Answer     string
	Turns      int
	Calls      int // tool calls made while answering
	Incomplete bool
	Err        string // set when the follow-up failed or was interrupted
	Started    time.Time
	Finished   time.Time
}

// Result is the outcome of a diagnosis session.
type Result struct {
	Report     string
	Calls      []ToolCall // all rounds, in execution order
	Turns      int        // initial diagnosis only
	Usage      Usage      // all rounds
	StopReason string
	// Incomplete is set when the initial diagnosis ended without a normal
	// final answer (output limit hit or turn budget exhausted).
	Incomplete bool
	FollowUps  []FollowUp
	Started    time.Time
	Finished   time.Time
}

// Agent drives diagnoses.
type Agent struct {
	provider llm.Provider
	reg      *tools.Registry
	cfg      Config
}

// New returns an Agent.
func New(provider llm.Provider, reg *tools.Registry, cfg Config) *Agent {
	if cfg.MaxTurns <= 0 {
		cfg.MaxTurns = 15
	}
	if cfg.FollowUpTurns <= 0 {
		cfg.FollowUpTurns = 6
	}
	if cfg.Parallel <= 0 {
		cfg.Parallel = 4
	}
	if cfg.Progress == nil {
		cfg.Progress = io.Discard
	}
	return &Agent{provider: provider, reg: reg, cfg: cfg}
}

// ErrRefused is returned when the model declines the request.
var ErrRefused = llm.ErrRefused

// Session is a diagnosis conversation that can continue with follow-up
// questions after the initial report.
type Session struct {
	a    *Agent
	conv llm.Conversation
	// pending holds tool calls from a turn that was never answered (e.g. the
	// run was interrupted); they must be resolved before the next user turn.
	pending []llm.ToolCall
	Result  *Result
}

// Diagnose runs a one-shot diagnosis.
func (a *Agent) Diagnose(ctx context.Context, req Request) (*Result, error) {
	s, err := a.Start(ctx, req)
	return s.Result, err
}

// Start runs the initial diagnosis and returns a session that can take
// follow-up questions. The session is returned even on error, so evidence
// gathered so far is kept.
func (a *Agent) Start(ctx context.Context, req Request) (*Session, error) {
	res := &Result{Started: time.Now()}
	s := &Session{a: a, Result: res}
	s.conv = a.provider.Start(systemPrompt, userPrompt(req, res.Started), a.toolSpecs())

	out, err := s.run(ctx, 0, a.cfg.MaxTurns)
	res.Turns = out.turns
	res.StopReason = out.stopReason
	res.Report = out.text
	res.Incomplete = out.incomplete
	res.Finished = time.Now()
	return s, err
}

// FollowUp asks a question in the same conversation. The model sees all
// earlier evidence and may call tools again within the follow-up budget.
func (s *Session) FollowUp(ctx context.Context, question string) (*FollowUp, error) {
	fu := FollowUp{Question: strings.TrimSpace(question), Started: time.Now()}
	s.resolvePending()
	reportMissing := s.Result.Report == "" && !answered(s.Result.FollowUps)
	s.conv.AddUserMessage(followUpPrompt(fu.Question, fu.Started.Sub(s.Result.Started), reportMissing))

	round := len(s.Result.FollowUps) + 1
	callsBefore := len(s.Result.Calls)
	out, err := s.run(ctx, round, s.a.cfg.FollowUpTurns)
	fu.Answer = out.text
	fu.Turns = out.turns
	fu.Incomplete = out.incomplete
	fu.Calls = len(s.Result.Calls) - callsBefore
	fu.Finished = time.Now()
	if err != nil {
		fu.Err = err.Error()
	}
	s.Result.FollowUps = append(s.Result.FollowUps, fu)
	s.Result.Finished = fu.Finished
	return &s.Result.FollowUps[len(s.Result.FollowUps)-1], err
}

// answered reports whether any follow-up produced an answer.
func answered(fus []FollowUp) bool {
	for _, f := range fus {
		if f.Answer != "" {
			return true
		}
	}
	return false
}

// resolvePending answers tool calls left open by an interrupted turn, so the
// history stays valid for the next user message.
func (s *Session) resolvePending() {
	if len(s.pending) == 0 {
		return
	}
	results := make([]llm.ToolResult, len(s.pending))
	for i, c := range s.pending {
		results[i] = llm.ToolResult{CallID: c.ID, Output: "not executed: the previous step was interrupted", IsError: true}
	}
	s.conv.AddToolResults(results, "")
	s.pending = nil
}

type runOutcome struct {
	text       string
	turns      int
	stopReason string
	incomplete bool
}

// run drives the tool loop for one user turn until the model answers
// without tools or the turn budget is spent.
func (s *Session) run(ctx context.Context, round, maxTurns int) (runOutcome, error) {
	a := s.a
	res := s.Result
	var out runOutcome
	label := "turn"
	if round > 0 {
		label = fmt.Sprintf("follow-up %d turn", round)
	}
	for turn := 1; turn <= maxTurns; turn++ {
		final := turn == maxTurns
		a.logf("── %s %d/%d: thinking…\n", label, turn, maxTurns)
		t, err := s.conv.Next(ctx, final)
		if t != nil {
			out.turns = turn
			out.stopReason = t.StopReason
			res.Usage.Input += t.Usage.Input
			res.Usage.Output += t.Usage.Output
			res.Usage.CacheRead += t.Usage.CacheRead
			res.Usage.CacheWrite += t.Usage.CacheWrite
		}
		if err != nil {
			return out, fmt.Errorf("turn %d: %w", turn, err)
		}
		if a.cfg.Verbose {
			for _, th := range t.Thinking {
				if strings.TrimSpace(th) != "" {
					a.logf("   💭 %s\n", indent(th))
				}
			}
		}

		if len(t.ToolCalls) == 0 {
			out.text = strings.TrimSpace(t.Text)
			out.incomplete = t.Truncated
			return out, nil
		}
		if a.cfg.Verbose && strings.TrimSpace(t.Text) != "" {
			a.logf("   %s\n", indent(t.Text))
		}

		s.pending = t.ToolCalls
		calls := a.runTools(ctx, round, turn, t.ToolCalls)
		if ctx.Err() != nil {
			// Interrupted mid-tools: leave the calls pending, keep partial evidence.
			res.Calls = append(res.Calls, calls...)
			return out, ctx.Err()
		}
		results := make([]llm.ToolResult, len(calls))
		for i, c := range calls {
			res.Calls = append(res.Calls, c)
			results[i] = llm.ToolResult{CallID: t.ToolCalls[i].ID, Output: c.Output, IsError: c.IsError}
		}
		note := ""
		if turn+1 == maxTurns {
			note = finalTurnNotice
		}
		s.conv.AddToolResults(results, note)
		s.pending = nil
	}
	// Only reachable if the final (tool-less) turn still returned tool calls.
	out.incomplete = true
	return out, nil
}

// IsInterrupted reports whether err came from a cancelled or timed-out context.
func IsInterrupted(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func (a *Agent) toolSpecs() []llm.ToolSpec {
	var specs []llm.ToolSpec
	for _, t := range a.reg.Tools() {
		props, required := a.reg.Schema(t)
		specs = append(specs, llm.ToolSpec{Name: t.Name, Description: t.Description, Properties: props, Required: required})
	}
	return specs
}

// runTools executes one turn's tool calls concurrently (bounded) and returns
// results in call order.
func (a *Agent) runTools(ctx context.Context, round, turn int, uses []llm.ToolCall) []ToolCall {
	out := make([]ToolCall, len(uses))
	sem := make(chan struct{}, a.cfg.Parallel)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i, u := range uses {
		a.logf("   ▶ %s %s\n", u.Name, compactJSON(u.Input))
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r := a.reg.Execute(ctx, u.Name, u.Input)
			out[i] = ToolCall{Round: round, Turn: turn, Name: u.Name, Input: compactJSON(u.Input), Output: r.Output, IsError: r.IsError, Elapsed: r.Elapsed}
			status := "ok"
			if r.IsError {
				status = "error: " + firstLine(r.Output)
			}
			mu.Lock()
			a.logf("   ✓ %s (%.1fs) %s\n", u.Name, r.Elapsed.Seconds(), status)
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

func (a *Agent) logf(format string, args ...any) {
	fmt.Fprintf(a.cfg.Progress, format, args...)
}

func compactJSON(raw json.RawMessage) string {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return string(raw)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

func indent(s string) string {
	return strings.ReplaceAll(strings.TrimSpace(s), "\n", "\n      ")
}
