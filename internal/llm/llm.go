// Package llm defines the provider-neutral interface the agent loop uses to
// talk to a model with tool calling. Each provider keeps its own wire-format
// conversation history, so provider-specific content (e.g. Claude thinking
// blocks) round-trips intact.
package llm

import (
	"context"
	"encoding/json"
	"errors"
)

// ToolSpec describes one tool as a JSON Schema object.
type ToolSpec struct {
	Name        string
	Description string
	Properties  map[string]any
	Required    []string
}

// ToolCall is a tool invocation requested by the model.
type ToolCall struct {
	ID    string
	Name  string
	Input json.RawMessage
}

// ToolResult answers one ToolCall.
type ToolResult struct {
	CallID  string
	Output  string
	IsError bool
}

// Usage is token usage for one turn.
type Usage struct {
	Input, Output, CacheRead, CacheWrite int64
}

// Turn is one assistant response.
type Turn struct {
	Text       string
	Thinking   []string // readable reasoning summaries, when the provider returns them
	ToolCalls  []ToolCall
	StopReason string
	Truncated  bool // hit the output token limit
	Usage      Usage
}

// ErrRefused is returned when the model declines the request.
var ErrRefused = errors.New("model declined the request")

// Conversation is a stateful exchange with a model.
type Conversation interface {
	// Next sends the conversation so far and appends the reply to history.
	// When final is true the model must answer without calling tools.
	Next(ctx context.Context, final bool) (*Turn, error)
	// AddToolResults appends results for the previous turn's tool calls, in
	// call order, optionally followed by a plain-text note to the model.
	AddToolResults(results []ToolResult, note string)
	// AddUserMessage appends a new user turn (a follow-up question). It must
	// only be called after a turn that ended without tool calls.
	AddUserMessage(text string)
}

// Provider starts conversations.
type Provider interface {
	Name() string
	Model() string
	Start(system, user string, tools []ToolSpec) Conversation
}
