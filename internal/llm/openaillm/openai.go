// Package openaillm implements llm.Provider on the OpenAI Chat Completions
// API with function calling. It speaks plain HTTP so any OpenAI-compatible
// endpoint works (OpenAI, Azure-style gateways, DeepSeek, Qwen, vLLM, Ollama).
package openaillm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/goldbeef/ai-performance-assistant/internal/llm"
)

const (
	DefaultBaseURL = "https://api.openai.com/v1"
	DefaultModel   = "gpt-5.1"
)

// Config configures the provider.
type Config struct {
	APIKey  string
	BaseURL string // default DefaultBaseURL
	Model   string // default DefaultModel
	// ReasoningEffort is sent as reasoning_effort when non-empty. Only
	// reasoning models accept it; leave empty for others.
	ReasoningEffort string
	HTTPClient      *http.Client
	MaxRetries      int // retries on 429/5xx/network errors; default 2
}

// Provider talks to a Chat Completions endpoint.
type Provider struct{ cfg Config }

func New(cfg Config) *Provider {
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if cfg.Model == "" {
		cfg.Model = DefaultModel
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Minute}
	}
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = 2
	}
	return &Provider{cfg: cfg}
}

func (p *Provider) Name() string  { return "openai" }
func (p *Provider) Model() string { return p.cfg.Model }

// ---- wire types ----

type message struct {
	Role       string     `json:"role"`
	Content    *string    `json:"content"`
	ToolCalls  []toolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	Refusal    string     `json:"refusal,omitempty"`
}

type toolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type toolDef struct {
	Type     string      `json:"type"`
	Function functionDef `json:"function"`
}

type functionDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

type request struct {
	Model           string    `json:"model"`
	Messages        []message `json:"messages"`
	Tools           []toolDef `json:"tools,omitempty"`
	ToolChoice      string    `json:"tool_choice,omitempty"`
	ReasoningEffort string    `json:"reasoning_effort,omitempty"`
}

type response struct {
	Choices []struct {
		Message      message `json:"message"`
		FinishReason string  `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens        int64 `json:"prompt_tokens"`
		CompletionTokens    int64 `json:"completion_tokens"`
		PromptTokensDetails struct {
			CachedTokens int64 `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
	} `json:"usage"`
}

// StatusError is a non-2xx response from the API.
type StatusError struct {
	StatusCode int
	Body       string
}

func (e *StatusError) Error() string {
	msg := e.Body
	var parsed struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal([]byte(e.Body), &parsed) == nil && parsed.Error.Message != "" {
		msg = parsed.Error.Message
	}
	if len(msg) > 500 {
		msg = msg[:500] + "…"
	}
	return fmt.Sprintf("openai: HTTP %d: %s", e.StatusCode, msg)
}

// ---- conversation ----

func (p *Provider) Start(system, user string, tools []llm.ToolSpec) llm.Conversation {
	defs := make([]toolDef, 0, len(tools))
	for _, t := range tools {
		props := t.Properties
		if props == nil {
			props = map[string]any{}
		}
		params := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
		if len(t.Required) > 0 {
			params["required"] = t.Required
		}
		defs = append(defs, toolDef{Type: "function", Function: functionDef{Name: t.Name, Description: t.Description, Parameters: params}})
	}
	return &conversation{
		p:     p,
		tools: defs,
		messages: []message{
			{Role: "system", Content: str(system)},
			{Role: "user", Content: str(user)},
		},
	}
}

type conversation struct {
	p        *Provider
	tools    []toolDef
	messages []message
}

func (c *conversation) Next(ctx context.Context, final bool) (*llm.Turn, error) {
	req := request{
		Model:           c.p.cfg.Model,
		Messages:        c.messages,
		Tools:           c.tools,
		ReasoningEffort: c.p.cfg.ReasoningEffort,
	}
	// tool_choice is rejected when no tools are defined (e.g. a plain
	// completion such as the eval judge).
	if final && len(c.tools) > 0 {
		req.ToolChoice = "none"
	}
	resp, err := c.p.do(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(resp.Choices) == 0 {
		return nil, fmt.Errorf("openai: response has no choices")
	}
	ch := resp.Choices[0]
	turn := &llm.Turn{
		StopReason: ch.FinishReason,
		Truncated:  ch.FinishReason == "length",
		Usage: llm.Usage{
			Input:     resp.Usage.PromptTokens,
			Output:    resp.Usage.CompletionTokens,
			CacheRead: resp.Usage.PromptTokensDetails.CachedTokens,
		},
	}
	if ch.Message.Refusal != "" || ch.FinishReason == "content_filter" {
		return turn, fmt.Errorf("%w: %s", llm.ErrRefused, ch.Message.Refusal)
	}

	// History: keep the assistant message as returned (content + tool_calls).
	am := message{Role: "assistant", Content: ch.Message.Content, ToolCalls: ch.Message.ToolCalls}
	if am.Content == nil && len(am.ToolCalls) == 0 {
		am.Content = str("")
	}
	c.messages = append(c.messages, am)

	if ch.Message.Content != nil {
		turn.Text = strings.TrimSpace(*ch.Message.Content)
	}
	for _, tc := range ch.Message.ToolCalls {
		args := tc.Function.Arguments
		if strings.TrimSpace(args) == "" {
			args = "{}"
		}
		turn.ToolCalls = append(turn.ToolCalls, llm.ToolCall{ID: tc.ID, Name: tc.Function.Name, Input: json.RawMessage(args)})
	}
	return turn, nil
}

func (c *conversation) AddToolResults(results []llm.ToolResult, note string) {
	for _, r := range results {
		out := r.Output
		if r.IsError {
			// Chat Completions has no is_error flag; mark it in the content.
			out = "ERROR: " + out
		}
		c.messages = append(c.messages, message{Role: "tool", ToolCallID: r.CallID, Content: str(out)})
	}
	if note != "" {
		c.messages = append(c.messages, message{Role: "user", Content: str(note)})
	}
}

func (c *conversation) AddUserMessage(text string) {
	c.messages = append(c.messages, message{Role: "user", Content: str(text)})
}

func (p *Provider) do(ctx context.Context, req request) (*response, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for attempt := 0; attempt <= p.cfg.MaxRetries; attempt++ {
		if attempt > 0 {
			wait := time.Duration(attempt*attempt) * 2 * time.Second
			if se, ok := lastErr.(*retryAfterError); ok && se.after > 0 {
				wait = se.after
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wait):
			}
		}
		resp, err := p.once(ctx, body)
		if err == nil {
			return resp, nil
		}
		if ra, ok := err.(*retryAfterError); ok {
			lastErr = ra
			continue
		}
		return nil, err
	}
	if ra, ok := lastErr.(*retryAfterError); ok {
		return nil, ra.err
	}
	return nil, lastErr
}

// retryAfterError marks a retryable failure.
type retryAfterError struct {
	err   error
	after time.Duration
}

func (e *retryAfterError) Error() string { return e.err.Error() }

func (p *Provider) once(ctx context.Context, body []byte) (*response, error) {
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.BaseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	if p.cfg.APIKey != "" {
		hreq.Header.Set("Authorization", "Bearer "+p.cfg.APIKey)
	}
	hresp, err := p.cfg.HTTPClient.Do(hreq)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		return nil, &retryAfterError{err: err}
	}
	defer hresp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(hresp.Body, 32<<20))
	if err != nil {
		return nil, &retryAfterError{err: err}
	}
	if hresp.StatusCode/100 != 2 {
		se := &StatusError{StatusCode: hresp.StatusCode, Body: string(data)}
		if hresp.StatusCode == 429 || hresp.StatusCode >= 500 {
			ra := &retryAfterError{err: se}
			if s, err := strconv.Atoi(hresp.Header.Get("Retry-After")); err == nil && s > 0 && s <= 60 {
				ra.after = time.Duration(s) * time.Second
			}
			return nil, ra
		}
		return nil, se
	}
	var out response
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("openai: decode response: %w", err)
	}
	return &out, nil
}

func str(s string) *string { return &s }
