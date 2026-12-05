// Package anthropicllm implements llm.Provider on the Claude Messages API.
package anthropicllm

import (
	"context"
	"encoding/json"

	"github.com/anthropics/anthropic-sdk-go/v2"

	"github.com/goldbeef/ai-performance-assistant/internal/llm"
)

const DefaultModel = "claude-opus-5-5"

// Provider talks to Claude via the official SDK.
type Provider struct {
	client anthropic.Client
	model  string
	effort string
}

// New returns a Claude provider. effort is low|medium|high|xhigh|max; empty
// means "high".
func New(client anthropic.Client, model, effort string) *Provider {
	if model == "" {
		model = DefaultModel
	}
	if effort == "" {
		effort = "high"
	}
	return &Provider{client: client, model: model, effort: effort}
}

func (p *Provider) Name() string  { return "anthropic" }
func (p *Provider) Model() string { return p.model }

func (p *Provider) Start(system, user string, tools []llm.ToolSpec) llm.Conversation {
	defs := make([]anthropic.BetaToolUnionParam, 0, len(tools))
	for _, t := range tools {
		def := anthropic.BetaToolParam{
			Name:        t.Name,
			Description: anthropic.String(t.Description),
			InputSchema: anthropic.BetaToolInputSchemaParam{
				Properties:  t.Properties,
				Required:    t.Required,
				ExtraFields: map[string]any{"additionalProperties": false},
			},
		}
		defs = append(defs, anthropic.BetaToolUnionParam{OfTool: &def})
	}
	return &conversation{
		p:      p,
		system: system,
		tools:  defs,
		messages: []anthropic.BetaMessageParam{
			anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(user)),
		},
	}
}

type conversation struct {
	p        *Provider
	system   string
	tools    []anthropic.BetaToolUnionParam
	messages []anthropic.BetaMessageParam
}

func (c *conversation) Next(ctx context.Context, final bool) (*llm.Turn, error) {
	params := anthropic.BetaMessageNewParams{
		Model:     c.p.model,
		MaxTokens: 16000,
		System:    []anthropic.BetaTextBlockParam{{Text: c.system}},
		Tools:     c.tools,
		Messages:  c.messages,
		Thinking: anthropic.BetaThinkingConfigParamUnion{OfAdaptive: &anthropic.BetaThinkingConfigAdaptiveParam{
			Display: anthropic.BetaThinkingConfigAdaptiveDisplaySummarized,
		}},
		OutputConfig: anthropic.BetaOutputConfigParam{Effort: anthropic.BetaOutputConfigEffort(c.p.effort)},
		// Automatic caching: tools + system + the growing history prefix is
		// re-sent every turn.
		CacheControl: anthropic.NewBetaCacheControlEphemeralParam(),
	}
	if supportsServerFallback(c.p.model) {
		// If a safety classifier declines a turn, the API re-serves it on a
		// suitable fallback model inside the same call.
		params.Betas = append(params.Betas, anthropic.AnthropicBetaServerSideFallback2026_07_01)
		params.Fallbacks = anthropic.BetaFallbacksParamOfDefault()
	}
	if final && len(c.tools) > 0 {
		params.ToolChoice = anthropic.BetaToolChoiceUnionParam{OfNone: &anthropic.BetaToolChoiceNoneParam{}}
	}

	resp, err := c.p.client.Beta.Messages.New(ctx, params)
	if err != nil {
		return nil, err
	}
	turn := &llm.Turn{
		StopReason: string(resp.StopReason),
		Truncated:  resp.StopReason == anthropic.BetaStopReasonMaxTokens,
		Usage: llm.Usage{
			Input:      resp.Usage.InputTokens,
			Output:     resp.Usage.OutputTokens,
			CacheRead:  resp.Usage.CacheReadInputTokens,
			CacheWrite: resp.Usage.CacheCreationInputTokens,
		},
	}
	if resp.StopReason == anthropic.BetaStopReasonRefusal {
		return turn, llm.ErrRefused
	}
	// Keep the full assistant content (including thinking blocks) in history.
	c.messages = append(c.messages, resp.ToParam())

	var text []string
	for _, block := range resp.Content {
		switch b := block.AsAny().(type) {
		case anthropic.BetaTextBlock:
			text = append(text, b.Text)
		case anthropic.BetaThinkingBlock:
			if b.Thinking != "" {
				turn.Thinking = append(turn.Thinking, b.Thinking)
			}
		case anthropic.BetaToolUseBlock:
			turn.ToolCalls = append(turn.ToolCalls, llm.ToolCall{ID: b.ID, Name: b.Name, Input: json.RawMessage(b.JSON.Input.Raw())})
		}
	}
	turn.Text = joinText(text)
	return turn, nil
}

func (c *conversation) AddToolResults(results []llm.ToolResult, note string) {
	blocks := make([]anthropic.BetaContentBlockParamUnion, 0, len(results)+1)
	for _, r := range results {
		blocks = append(blocks, anthropic.NewBetaToolResultBlock(r.CallID, r.Output, r.IsError))
	}
	if note != "" {
		blocks = append(blocks, anthropic.NewBetaTextBlock(note))
	}
	c.messages = append(c.messages, anthropic.NewBetaUserMessage(blocks...))
}

func (c *conversation) AddUserMessage(text string) {
	c.messages = append(c.messages, anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(text)))
}

func supportsServerFallback(model string) bool {
	switch model {
	case "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5", "claude-fable-5-1", "claude-fable-5-2":
		return true
	}
	return false
}

func joinText(parts []string) string {
	out := ""
	for _, p := range parts {
		if p == "" {
			continue
		}
		if out != "" {
			out += "\n\n"
		}
		out += p
	}
	return out
}
