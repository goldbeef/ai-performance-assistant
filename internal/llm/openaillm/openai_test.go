package openaillm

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

	"github.com/goldbeef/ai-performance-assistant/internal/llm"
)

type fakeAPI struct {
	mu        sync.Mutex
	responses []func(w http.ResponseWriter)
	requests  []map[string]any
	auth      []string
	paths     []string
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	var req map[string]any
	_ = json.Unmarshal(body, &req)
	f.requests = append(f.requests, req)
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	f.paths = append(f.paths, r.URL.Path)
	if len(f.responses) == 0 {
		w.WriteHeader(500)
		return
	}
	next := f.responses[0]
	f.responses = f.responses[1:]
	next(w)
}

func ok(body string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}
}

func status(code int, body string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}
}

func newProvider(t *testing.T, api *fakeAPI, effort string) *Provider {
	t.Helper()
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	return New(Config{APIKey: "sk-test", BaseURL: srv.URL + "/v1/", Model: "gpt-test", ReasoningEffort: effort})
}

var spec = []llm.ToolSpec{{
	Name: "vmstat", Description: "vm stats",
	Properties: map[string]any{"duration": map[string]any{"type": "integer"}},
}, {
	Name: "process_info", Description: "proc", Required: []string{"pid"},
	Properties: map[string]any{"pid": map[string]any{"type": "integer"}},
}}

func TestConversationWireFormat(t *testing.T) {
	api := &fakeAPI{responses: []func(http.ResponseWriter){
		ok(`{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[
			{"id":"call_1","type":"function","function":{"name":"vmstat","arguments":"{\"duration\":2}"}},
			{"id":"call_2","type":"function","function":{"name":"process_info","arguments":""}}]}}],
			"usage":{"prompt_tokens":100,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":64}}}`),
		ok(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"## Summary\nCPU saturated"}}],"usage":{"prompt_tokens":150,"completion_tokens":30}}`),
	}}
	p := newProvider(t, api, "high")
	conv := p.Start("SYS", "USER", spec)

	t1, err := conv.Next(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(t1.ToolCalls) != 2 || t1.ToolCalls[0].ID != "call_1" || string(t1.ToolCalls[0].Input) != `{"duration":2}` || string(t1.ToolCalls[1].Input) != "{}" {
		t.Fatalf("tool calls: %+v", t1.ToolCalls)
	}
	if t1.Usage.Input != 100 || t1.Usage.CacheRead != 64 {
		t.Fatalf("usage: %+v", t1.Usage)
	}

	conv.AddToolResults([]llm.ToolResult{
		{CallID: "call_1", Output: "r b\n1 0"},
		{CallID: "call_2", Output: "pid is required", IsError: true},
	}, "budget note")
	t2, err := conv.Next(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if t2.Text != "## Summary\nCPU saturated" || len(t2.ToolCalls) != 0 {
		t.Fatalf("final turn: %+v", t2)
	}

	if api.paths[0] != "/v1/chat/completions" || api.auth[0] != "Bearer sk-test" {
		t.Fatalf("path/auth: %v %v", api.paths, api.auth)
	}
	r0 := api.requests[0]
	if r0["model"] != "gpt-test" || r0["reasoning_effort"] != "high" {
		t.Fatalf("request 0: %v", r0)
	}
	if _, ok := r0["tool_choice"]; ok {
		t.Fatal("first turn must not set tool_choice")
	}
	tools := r0["tools"].([]any)
	fn := tools[1].(map[string]any)["function"].(map[string]any)
	params := fn["parameters"].(map[string]any)
	if fn["name"] != "process_info" || params["type"] != "object" || params["additionalProperties"] != false || params["required"].([]any)[0] != "pid" {
		t.Fatalf("tool def: %v", fn)
	}

	r1 := api.requests[1]
	if r1["tool_choice"] != "none" {
		t.Fatalf("final turn tool_choice: %v", r1["tool_choice"])
	}
	msgs := r1["messages"].([]any)
	roles := []string{}
	for _, m := range msgs {
		roles = append(roles, m.(map[string]any)["role"].(string))
	}
	if strings.Join(roles, ",") != "system,user,assistant,tool,tool,user" {
		t.Fatalf("roles: %v", roles)
	}
	asst := msgs[2].(map[string]any)
	if len(asst["tool_calls"].([]any)) != 2 {
		t.Fatalf("assistant tool_calls not preserved: %v", asst)
	}
	tool2 := msgs[4].(map[string]any)
	if tool2["tool_call_id"] != "call_2" || tool2["content"] != "ERROR: pid is required" {
		t.Fatalf("tool result: %v", tool2)
	}
	if msgs[5].(map[string]any)["content"] != "budget note" {
		t.Fatalf("note: %v", msgs[5])
	}
}

func TestNoReasoningEffortByDefault(t *testing.T) {
	api := &fakeAPI{responses: []func(http.ResponseWriter){
		ok(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"hi"}}]}`),
	}}
	p := newProvider(t, api, "")
	if _, err := p.Start("s", "u", spec).Next(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if _, ok := api.requests[0]["reasoning_effort"]; ok {
		t.Fatal("reasoning_effort must be omitted when unset")
	}
}

func TestRefusal(t *testing.T) {
	api := &fakeAPI{responses: []func(http.ResponseWriter){
		ok(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":null,"refusal":"no"}}]}`),
	}}
	_, err := newProvider(t, api, "").Start("s", "u", spec).Next(context.Background(), false)
	if !errors.Is(err, llm.ErrRefused) {
		t.Fatalf("err = %v", err)
	}
}

func TestRetryOn429ThenSuccess(t *testing.T) {
	api := &fakeAPI{responses: []func(http.ResponseWriter){
		status(429, `{"error":{"message":"slow down"}}`),
		ok(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"done"}}]}`),
	}}
	p := newProvider(t, api, "")
	p.cfg.MaxRetries = 1
	turn, err := p.Start("s", "u", spec).Next(context.Background(), false)
	if err != nil || turn.Text != "done" || len(api.requests) != 2 {
		t.Fatalf("turn=%+v err=%v requests=%d", turn, err, len(api.requests))
	}
}

func TestClientErrorNotRetried(t *testing.T) {
	api := &fakeAPI{responses: []func(http.ResponseWriter){
		status(401, `{"error":{"message":"Incorrect API key provided"}}`),
	}}
	_, err := newProvider(t, api, "").Start("s", "u", spec).Next(context.Background(), false)
	var se *StatusError
	if !errors.As(err, &se) || se.StatusCode != 401 || !strings.Contains(err.Error(), "Incorrect API key") {
		t.Fatalf("err = %v", err)
	}
	if len(api.requests) != 1 {
		t.Fatalf("401 must not be retried, got %d requests", len(api.requests))
	}
}

// A plain completion (no tools, e.g. the eval judge) asked for a final
// answer must not send tool_choice: the API rejects it with HTTP 400.
func TestFinalWithoutToolsOmitsToolChoice(t *testing.T) {
	api := &fakeAPI{responses: []func(http.ResponseWriter){
		ok(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"score\":9}"}}]}`),
	}}
	p := newProvider(t, api, "")
	turn, err := p.Start("judge", "grade this", nil).Next(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if turn.Text != `{"score":9}` {
		t.Errorf("text = %q", turn.Text)
	}
	for _, k := range []string{"tool_choice", "tools"} {
		if _, ok := api.requests[0][k]; ok {
			t.Errorf("%s must be omitted without tools: %v", k, api.requests[0])
		}
	}
}
