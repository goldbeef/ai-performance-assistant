package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/goldbeef/ai-performance-assistant/internal/llm/anthropicllm"
	"github.com/goldbeef/ai-performance-assistant/internal/llm/openaillm"
	"github.com/goldbeef/ai-performance-assistant/internal/tools"
)

type stubRunner struct{}

func (stubRunner) Run(_ context.Context, c tools.Command) (tools.CmdResult, error) {
	return tools.CmdResult{Path: "/usr/bin/" + c.Names[0], Args: c.Args, Stdout: "r  b  us sy id wa\n9  0  95  5  0  0\n"}, nil
}

// fakeAPI serves canned Messages API responses in order and records requests.
type fakeAPI struct {
	mu        sync.Mutex
	responses []string
	requests  []map[string]any
	headers   []http.Header
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	var req map[string]any
	_ = json.Unmarshal(body, &req)
	f.requests = append(f.requests, req)
	f.headers = append(f.headers, r.Header.Clone())
	if len(f.responses) == 0 {
		http.Error(w, `{"type":"error","error":{"type":"invalid_request_error","message":"no more responses"}}`, 400)
		return
	}
	if f.responses[0] == "FAIL" { // simulate a failed call
		f.responses = f.responses[1:]
		http.Error(w, `{"type":"error","error":{"type":"invalid_request_error","message":"simulated failure"}}`, 400)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, f.responses[0])
	f.responses = f.responses[1:]
}

func msg(stop string, content string) string {
	return `{"id":"msg_x","type":"message","role":"assistant","model":"claude-opus-5-5","content":` + content +
		`,"stop_reason":"` + stop + `","usage":{"input_tokens":100,"output_tokens":20,"cache_read_input_tokens":50}}`
}

func newTestAgent(t *testing.T, api *fakeAPI, maxTurns int) *Agent {
	t.Helper()
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	client := anthropic.NewClient(option.WithBaseURL(srv.URL), option.WithAPIKey("test"), option.WithMaxRetries(0))
	env := &tools.Env{
		Runner: stubRunner{}, ProcRoot: t.TempDir(), SysRoot: t.TempDir(), OS: "linux",
		MaxOutput: 8000, MaxDuration: 30, IsRoot: func() bool { return true },
	}
	return New(anthropicllm.New(client, "", ""), tools.NewRegistry(env, tools.Options{}), Config{MaxTurns: maxTurns})
}

func TestDiagnoseLoop(t *testing.T) {
	api := &fakeAPI{responses: []string{
		msg("tool_use", `[{"type":"thinking","thinking":"check cpu","signature":"sig"},
			{"type":"tool_use","id":"tu_1","name":"vmstat","input":{"duration":2}},
			{"type":"tool_use","id":"tu_2","name":"mpstat","input":{"duration":2}}]`),
		msg("end_turn", `[{"type":"text","text":"### Summary\nCPU saturated"}]`),
	}}
	a := newTestAgent(t, api, 10)
	res, err := a.Diagnose(context.Background(), Request{Symptom: "P99 jitter", PID: 0})
	if err != nil {
		t.Fatal(err)
	}
	if res.Report != "### Summary\nCPU saturated" || res.Turns != 2 || len(res.Calls) != 2 || res.Incomplete {
		t.Fatalf("result: %+v", res)
	}
	if res.Calls[0].Name != "vmstat" || res.Calls[0].Input != `{"duration":2}` || !strings.Contains(res.Calls[0].Output, "vmstat -w 1 3") {
		t.Fatalf("call 0: %+v", res.Calls[0])
	}
	if res.Usage.Input != 200 || res.Usage.CacheRead != 100 {
		t.Fatalf("usage: %+v", res.Usage)
	}

	first := api.requests[0]
	if first["model"] != "claude-opus-5-5" || first["fallbacks"] != "default" {
		t.Fatalf("first request model/fallbacks: %v %v", first["model"], first["fallbacks"])
	}
	if !strings.Contains(api.headers[0].Get("anthropic-beta"), "server-side-fallback-2026-07-01") {
		t.Fatalf("beta header: %q", api.headers[0].Get("anthropic-beta"))
	}
	if oc, _ := first["output_config"].(map[string]any); oc["effort"] != "high" {
		t.Fatalf("effort: %v", first["output_config"])
	}
	toolsSent, _ := first["tools"].([]any)
	if len(toolsSent) < 10 {
		t.Fatalf("expected the tool catalog, got %d tools", len(toolsSent))
	}

	// Second request: history = user, assistant (thinking kept), user(tool results in order).
	msgs := api.requests[1]["messages"].([]any)
	if len(msgs) != 3 {
		t.Fatalf("history length %d", len(msgs))
	}
	asst := msgs[1].(map[string]any)["content"].([]any)
	if asst[0].(map[string]any)["type"] != "thinking" {
		t.Fatal("thinking block must be preserved in history")
	}
	results := msgs[2].(map[string]any)["content"].([]any)
	if len(results) != 2 || results[0].(map[string]any)["tool_use_id"] != "tu_1" || results[1].(map[string]any)["tool_use_id"] != "tu_2" {
		t.Fatalf("tool results: %v", results)
	}
}

func TestFinalTurnForcesReport(t *testing.T) {
	api := &fakeAPI{responses: []string{
		msg("tool_use", `[{"type":"tool_use","id":"tu_1","name":"vmstat","input":{}}]`),
		msg("end_turn", `[{"type":"text","text":"report"}]`),
	}}
	a := newTestAgent(t, api, 2)
	res, err := a.Diagnose(context.Background(), Request{Symptom: "slow"})
	if err != nil || res.Report != "report" {
		t.Fatalf("%+v %v", res, err)
	}
	if _, ok := api.requests[0]["tool_choice"]; ok {
		t.Fatal("first turn must not restrict tools")
	}
	if tc, _ := api.requests[1]["tool_choice"].(map[string]any); tc["type"] != "none" {
		t.Fatalf("final turn tool_choice: %v", api.requests[1]["tool_choice"])
	}
	msgs := api.requests[1]["messages"].([]any)
	last := msgs[len(msgs)-1].(map[string]any)["content"].([]any)
	if txt, _ := last[len(last)-1].(map[string]any)["text"].(string); !strings.Contains(txt, "budget exhausted") {
		t.Fatalf("final notice missing: %v", last)
	}
}

func TestToolErrorsReturnedToModel(t *testing.T) {
	api := &fakeAPI{responses: []string{
		msg("tool_use", `[{"type":"tool_use","id":"tu_1","name":"process_info","input":{"pid":999999}}]`),
		msg("end_turn", `[{"type":"text","text":"ok"}]`),
	}}
	a := newTestAgent(t, api, 5)
	res, err := a.Diagnose(context.Background(), Request{Symptom: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Calls[0].IsError {
		t.Fatal("expected tool error")
	}
	msgs := api.requests[1]["messages"].([]any)
	tr := msgs[2].(map[string]any)["content"].([]any)[0].(map[string]any)
	if tr["is_error"] != true {
		t.Fatalf("is_error not sent: %v", tr)
	}
}

func TestRefusal(t *testing.T) {
	api := &fakeAPI{responses: []string{msg("refusal", `[]`)}}
	a := newTestAgent(t, api, 5)
	_, err := a.Diagnose(context.Background(), Request{Symptom: "x"})
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("err = %v", err)
	}
}

func TestDiagnoseWithOpenAI(t *testing.T) {
	api := &fakeAPI{responses: []string{
		`{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[
			{"id":"call_1","type":"function","function":{"name":"vmstat","arguments":"{\"duration\":2}"}}]}}],
			"usage":{"prompt_tokens":100,"completion_tokens":10}}`,
		`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"## Summary\nCPU saturated"}}],
			"usage":{"prompt_tokens":200,"completion_tokens":40}}`,
	}}
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	env := &tools.Env{
		Runner: stubRunner{}, ProcRoot: t.TempDir(), SysRoot: t.TempDir(), OS: "linux",
		MaxOutput: 8000, MaxDuration: 30, IsRoot: func() bool { return true },
	}
	p := openaillm.New(openaillm.Config{APIKey: "k", BaseURL: srv.URL, Model: "gpt-test"})
	a := New(p, tools.NewRegistry(env, tools.Options{}), Config{MaxTurns: 5})
	res, err := a.Diagnose(context.Background(), Request{Symptom: "slow"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Report != "## Summary\nCPU saturated" || len(res.Calls) != 1 || res.Calls[0].Name != "vmstat" || res.Usage.Input != 300 {
		t.Fatalf("result: %+v", res)
	}
	msgs := api.requests[1]["messages"].([]any)
	tool := msgs[3].(map[string]any)
	if tool["role"] != "tool" || tool["tool_call_id"] != "call_1" || !strings.Contains(tool["content"].(string), "vmstat -w 1 3") {
		t.Fatalf("tool message: %v", tool)
	}
}

func TestHealthCheckPrompt(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	p := userPrompt(Request{}, now)
	for _, want := range []string{"proactive health check", "### Health", "[critical]", "### Not covered"} {
		if !strings.Contains(p, want) {
			t.Errorf("health prompt missing %q", want)
		}
	}
	if strings.Contains(p, "Symptom reported") || strings.Contains(p, "examine that process closely") {
		t.Errorf("unexpected text in plain health prompt:\n%s", p)
	}
	withPID := userPrompt(Request{Symptom: "   ", PID: 42}, now)
	if !strings.Contains(withPID, "examine that process closely") || !strings.Contains(withPID, "Suspect process PID: 42") {
		t.Errorf("pid health prompt:\n%s", withPID)
	}
	normal := userPrompt(Request{Symptom: "P99 jitter"}, now)
	if strings.Contains(normal, "proactive health check") || !strings.Contains(normal, "Symptom reported by the user:\nP99 jitter") {
		t.Errorf("symptom prompt:\n%s", normal)
	}
	if !IsHealthCheck(Request{Symptom: " \n"}) || IsHealthCheck(Request{Symptom: "x"}) {
		t.Error("IsHealthCheck")
	}
}

func TestHealthCheckSystemPromptUnchanged(t *testing.T) {
	// Both modes must send the identical system prompt so the cached prefix
	// (tools + system) is shared.
	api := &fakeAPI{responses: []string{
		msg("end_turn", `[{"type":"text","text":"### Health\nhealthy"}]`),
		msg("end_turn", `[{"type":"text","text":"report"}]`),
	}}
	a := newTestAgent(t, api, 3)
	if _, err := a.Diagnose(context.Background(), Request{}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Diagnose(context.Background(), Request{Symptom: "slow"}); err != nil {
		t.Fatal(err)
	}
	s0, _ := json.Marshal(api.requests[0]["system"])
	s1, _ := json.Marshal(api.requests[1]["system"])
	if string(s0) != string(s1) {
		t.Fatal("system prompt differs between health check and symptom mode")
	}
	first := api.requests[0]["messages"].([]any)[0].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(first, "proactive health check") {
		t.Fatalf("first message: %s", first)
	}
}

func TestFollowUp(t *testing.T) {
	api := &fakeAPI{responses: []string{
		// initial diagnosis: one tool round, then the report
		msg("tool_use", `[{"type":"tool_use","id":"tu_1","name":"vmstat","input":{"duration":2}}]`),
		msg("end_turn", `[{"type":"text","text":"### Summary\nCPU saturated"}]`),
		// follow-up 1: re-sample, then answer
		msg("tool_use", `[{"type":"tool_use","id":"tu_2","name":"mpstat","input":{"duration":2}}]`),
		msg("end_turn", `[{"type":"text","text":"still saturated, mpstat %usr 99"}]`),
		// follow-up 2: answer from existing evidence
		msg("end_turn", `[{"type":"text","text":"no need to re-sample"}]`),
	}}
	a := newTestAgent(t, api, 5)
	s, err := a.Start(context.Background(), Request{Symptom: "slow"})
	if err != nil || s.Result.Report != "### Summary\nCPU saturated" {
		t.Fatalf("start: %+v %v", s.Result, err)
	}

	fu, err := s.FollowUp(context.Background(), "still saturated?")
	if err != nil || fu.Answer != "still saturated, mpstat %usr 99" || fu.Turns != 2 || fu.Calls != 1 {
		t.Fatalf("follow-up 1: %+v %v", fu, err)
	}
	fu2, err := s.FollowUp(context.Background(), "re-sample?")
	if err != nil || fu2.Answer != "no need to re-sample" || fu2.Calls != 0 {
		t.Fatalf("follow-up 2: %+v %v", fu2, err)
	}

	res := s.Result
	if len(res.FollowUps) != 2 || len(res.Calls) != 2 || res.Calls[0].Round != 0 || res.Calls[1].Round != 1 {
		t.Fatalf("result: %+v", res)
	}
	if res.Report != "### Summary\nCPU saturated" || res.Turns != 2 {
		t.Fatal("initial report/turns must not be overwritten by follow-ups")
	}
	if res.Usage.Input != 500 {
		t.Fatalf("usage should cover all rounds: %+v", res.Usage)
	}

	// Follow-up 1's first request carries the whole history plus the question.
	msgs := api.requests[2]["messages"].([]any)
	if len(msgs) != 5 { // user, assistant(tool), user(result), assistant(report), user(follow-up)
		t.Fatalf("history length %d", len(msgs))
	}
	last := msgs[4].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(last, "[follow-up] still saturated?") || !strings.Contains(last, "do not rewrite the whole report") {
		t.Fatalf("follow-up message: %s", last)
	}
	if _, ok := api.requests[2]["tool_choice"]; ok {
		t.Fatal("follow-up must allow tools")
	}
	// Follow-up 2 continues the same conversation.
	if n := len(api.requests[4]["messages"].([]any)); n != 9 {
		t.Fatalf("follow-up 2 history length %d", n)
	}
}

func TestFollowUpBudget(t *testing.T) {
	api := &fakeAPI{responses: []string{
		msg("end_turn", `[{"type":"text","text":"report"}]`),
		msg("tool_use", `[{"type":"tool_use","id":"tu_1","name":"vmstat","input":{}}]`),
		msg("end_turn", `[{"type":"text","text":"answer"}]`),
	}}
	a := newTestAgent(t, api, 5)
	a.cfg.FollowUpTurns = 2
	s, _ := a.Start(context.Background(), Request{Symptom: "x"})
	if _, err := s.FollowUp(context.Background(), "q"); err != nil {
		t.Fatal(err)
	}
	if tc, _ := api.requests[2]["tool_choice"].(map[string]any); tc["type"] != "none" {
		t.Fatalf("last follow-up turn must disable tools: %v", api.requests[2]["tool_choice"])
	}
}

func TestFollowUpAfterInterruptedTools(t *testing.T) {
	api := &fakeAPI{responses: []string{
		msg("tool_use", `[{"type":"tool_use","id":"tu_1","name":"vmstat","input":{}}]`),
		msg("end_turn", `[{"type":"text","text":"answer"}]`),
	}}
	a := newTestAgent(t, api, 5)
	ctx, cancel := context.WithCancel(context.Background())
	a.reg = tools.NewRegistry(&tools.Env{
		Runner: cancelRunner{cancel}, ProcRoot: t.TempDir(), SysRoot: t.TempDir(), OS: "linux",
		MaxOutput: 8000, MaxDuration: 30, IsRoot: func() bool { return true },
	}, tools.Options{})
	s, err := a.Start(ctx, Request{Symptom: "x"})
	if !IsInterrupted(err) {
		t.Fatalf("want interruption, got %v", err)
	}
	if _, err := s.FollowUp(context.Background(), "continue"); err != nil {
		t.Fatal(err)
	}
	// The open tool call must be closed with an error result before the question.
	msgs := api.requests[1]["messages"].([]any)
	if len(msgs) != 4 {
		t.Fatalf("history length %d", len(msgs))
	}
	tr := msgs[2].(map[string]any)["content"].([]any)[0].(map[string]any)
	if tr["tool_use_id"] != "tu_1" || tr["is_error"] != true {
		t.Fatalf("pending call not resolved: %v", tr)
	}
}

// cancelRunner simulates Ctrl-C while a tool is running.
type cancelRunner struct{ cancel context.CancelFunc }

func (c cancelRunner) Run(ctx context.Context, cmd tools.Command) (tools.CmdResult, error) {
	c.cancel()
	return tools.CmdResult{Path: cmd.Names[0], ExitCode: -1}, ctx.Err()
}

func TestFollowUpResumesAfterError(t *testing.T) {
	api := &fakeAPI{responses: []string{
		msg("tool_use", `[{"type":"tool_use","id":"tu_1","name":"vmstat","input":{}}]`),
		"FAIL",
		msg("end_turn", `[{"type":"text","text":"### Summary\ncomplete report"}]`),
		msg("end_turn", `[{"type":"text","text":"plain follow-up"}]`),
	}}
	a := newTestAgent(t, api, 5)
	s, err := a.Start(context.Background(), Request{Symptom: "x"})
	if err == nil || s.Result.Report != "" || len(s.Result.Calls) != 1 {
		t.Fatalf("want failed start with evidence: %+v %v", s.Result, err)
	}
	fu, err := s.FollowUp(context.Background(), "continue")
	if err != nil || fu.Answer != "### Summary\ncomplete report" {
		t.Fatalf("resume: %+v %v", fu, err)
	}
	text := func(i int) string {
		msgs := api.requests[i]["messages"].([]any)
		return msgs[len(msgs)-1].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	}
	if q := text(2); !strings.Contains(q, "[continue] continue") || !strings.Contains(q, "complete report") {
		t.Fatalf("resume prompt: %s", q)
	}
	if _, err := s.FollowUp(context.Background(), "again"); err != nil {
		t.Fatal(err)
	}
	if q := text(3); !strings.Contains(q, "[follow-up] again") {
		t.Fatalf("after a report exists, follow-ups use the normal prompt: %s", q)
	}
}
