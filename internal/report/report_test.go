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
		Report:  "### 结论\nCPU 饱和",
		Turns:   3,
		Started: start, Finished: start.Add(95 * time.Second),
		Calls: []agent.ToolCall{
			{Turn: 1, Name: "vmstat", Input: `{"duration":5}`, Output: "has ``` fence\n", Elapsed: 5 * time.Second},
			{Turn: 2, Name: "runqlat", Input: `{}`, Output: "needs root", IsError: true},
		},
		Incomplete: true,
	}
	md := Render(Meta{Model: "claude-opus-5-5", Symptom: "P99 | 抖动", Kernel: "6.8.0"}, r)
	for _, want := range []string{
		"# 性能诊断报告",
		"| 现象 | P99 \\| 抖动 |",
		"| 轮次 / 工具调用 | 3 / 2 |",
		"| 耗时 | 1m35s |",
		"⚠️ 诊断未正常结束",
		"### 结论\nCPU 饱和",
		"| 2 | 诊断 | 2 | `runqlat` | `{}` | 0.0s | error |",
		"````text\nhas ``` fence\n````",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in:\n%s", want, md)
		}
	}
}

func TestRenderHealthCheck(t *testing.T) {
	start := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	md := Render(Meta{Model: "openai / gpt-5"}, &agent.Result{Report: "### 健康状况\n健康", Started: start, Finished: start})
	if !strings.HasPrefix(md, "# 性能体检报告") || !strings.Contains(md, "| 模式 | 体检（未提供现象描述） |") || strings.Contains(md, "| 现象 |") {
		t.Fatalf("got:\n%s", md)
	}
}

func TestRenderFollowUps(t *testing.T) {
	start := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	r := &agent.Result{
		Report: "### 结论\nX", Started: start, Finished: start,
		Calls: []agent.ToolCall{
			{Round: 0, Turn: 1, Name: "vmstat", Input: "{}"},
			{Round: 1, Turn: 1, Name: "mpstat", Input: "{}"},
		},
		FollowUps: []agent.FollowUp{
			{Question: "还饱和吗？", Answer: "是的", Turns: 2, Calls: 1, Started: start.Add(time.Minute), Finished: start.Add(90 * time.Second)},
			{Question: "第二个", Err: "context canceled", Started: start, Finished: start},
		},
	}
	md := Render(Meta{Symptom: "慢"}, r)
	for _, want := range []string{
		"| 轮次 / 工具调用 | 0 / 1 |",
		"| 追问 | 2 次（2 轮，1 次工具调用） |",
		"## 追问 1：还饱和吗？",
		"_10:01:00，2 轮，1 次工具调用，耗时 30s_",
		"是的",
		"> ⚠️ 追问未完成：context canceled",
		"| 2 | 追问 1 | 1 | `mpstat` |",
		"### 2. [追问 1] mpstat",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in:\n%s", want, md)
		}
	}
	if strings.Index(md, "## 追问 1") > strings.Index(md, "## 附录") {
		t.Error("follow-ups must come before the appendix")
	}
}

func TestRenderWatchTrigger(t *testing.T) {
	start := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	r := &agent.Result{Report: "### 结论\n直接回收", Started: start, Finished: start.Add(time.Minute)}
	out := Render(Meta{
		Trigger: "mem_pressure: tasks stalled on memory", TriggerAt: start,
		TimelineBefore: "TIME cpu_util\n10:00:00 5  <== trigger\n", TimelineAfter: "TIME cpu_util\n10:00:30 3\n",
	}, r)
	for _, want := range []string{"# 性能诊断报告（监控触发）", "| 触发 | 10:00:00 mem_pressure", "## 触发前的逐秒时间线", "## 诊断", "## 触发后的逐秒时间线"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(out, "体检") {
		t.Error("a triggered run without a symptom is not a health check")
	}
	if strings.Index(out, "触发前") > strings.Index(out, "直接回收") {
		t.Error("the pre-trigger timeline should precede the diagnosis")
	}
}
