package report

import (
	"strings"
	"testing"
	"time"

	"github.com/goldbeef/ai-performance-assistant/internal/agent"
)

func TestRender(t *testing.T) {
	start := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	r := &agent.Result{
		Report:  "### Summary\nCPU saturated",
		Turns:   3,
		Started: start, Finished: start.Add(95 * time.Second),
		Calls: []agent.ToolCall{
			{Turn: 1, Name: "vmstat", Input: `{"duration":5}`, Output: "has ``` fence\n", Elapsed: 5 * time.Second},
			{Turn: 2, Name: "runqlat", Input: `{}`, Output: "needs root", IsError: true},
		},
		Incomplete: true,
	}
	md := Render(Meta{Model: "claude-opus-5-5", Symptom: "P99 | jitter", Kernel: "6.8.0"}, r)
	for _, want := range []string{
		"# Performance Diagnosis Report",
		"| Symptom | P99 \\| jitter |",
		"| Turns / tool calls | 3 / 2 |",
		"| Duration | 1m35s |",
		"⚠️ The diagnosis did not finish normally",
		"### Summary\nCPU saturated",
		"| 2 | diagnosis | 2 | `runqlat` | `{}` | 0.0s | error |",
		"````text\nhas ``` fence\n````",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in:\n%s", want, md)
		}
	}
}

func TestRenderHealthCheck(t *testing.T) {
	start := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	md := Render(Meta{Model: "openai / gpt-5"}, &agent.Result{Report: "### Health\nhealthy", Started: start, Finished: start})
	if !strings.HasPrefix(md, "# Performance Health Check Report") || !strings.Contains(md, "| Mode | health check (no symptom given) |") || strings.Contains(md, "| Symptom |") {
		t.Fatalf("got:\n%s", md)
	}
}

func TestRenderFollowUps(t *testing.T) {
	start := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	r := &agent.Result{
		Report: "### Summary\nX", Started: start, Finished: start,
		Calls: []agent.ToolCall{
			{Round: 0, Turn: 1, Name: "vmstat", Input: "{}"},
			{Round: 1, Turn: 1, Name: "mpstat", Input: "{}"},
		},
		FollowUps: []agent.FollowUp{
			{Question: "still saturated?", Answer: "yes", Turns: 2, Calls: 1, Started: start.Add(time.Minute), Finished: start.Add(90 * time.Second)},
			{Question: "second", Err: "context canceled", Started: start, Finished: start},
		},
	}
	md := Render(Meta{Symptom: "slow"}, r)
	for _, want := range []string{
		"| Turns / tool calls | 0 / 1 |",
		"| Follow-ups | 2 (2 turns, 1 tool calls) |",
		"## Follow-up 1: still saturated?",
		"_10:01:00, 2 turns, 1 tool calls, took 30s_",
		"yes",
		"> ⚠️ Follow-up did not finish: context canceled",
		"| 2 | follow-up 1 | 1 | `mpstat` |",
		"### 2. [follow-up 1] mpstat",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in:\n%s", want, md)
		}
	}
	if strings.Index(md, "## Follow-up 1") > strings.Index(md, "## Appendix") {
		t.Error("follow-ups must come before the appendix")
	}
}

func TestRenderWatchTrigger(t *testing.T) {
	start := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	r := &agent.Result{Report: "### Summary\ndirect reclaim", Started: start, Finished: start.Add(time.Minute)}
	out := Render(Meta{
		Trigger: "mem_pressure: tasks stalled on memory", TriggerAt: start,
		TimelineBefore: "TIME cpu_util\n10:00:00 5  <== trigger\n", TimelineAfter: "TIME cpu_util\n10:00:30 3\n",
	}, r)
	for _, want := range []string{"# Performance Diagnosis Report (watch-triggered)", "| Trigger | 10:00:00 mem_pressure", "## Per-second timeline before the trigger", "## Diagnosis", "## Per-second timeline after the trigger"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(out, "Health Check") {
		t.Error("a triggered run without a symptom is not a health check")
	}
	if strings.Index(out, "before the trigger") > strings.Index(out, "direct reclaim") {
		t.Error("the pre-trigger timeline should precede the diagnosis")
	}
}
