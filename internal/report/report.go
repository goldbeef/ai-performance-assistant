// Package report renders a diagnosis result as Markdown.
package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/goldbeef/ai-performance-assistant/internal/agent"
)

// Meta is run metadata shown in the report header.
type Meta struct {
	Host    string
	Kernel  string
	Model   string
	Symptom string
	PID     int
	// Set when perfdiag watch started the diagnosis.
	Trigger        string // one-line event description
	TriggerAt      time.Time
	TimelineBefore string // per-second samples before the trigger
	TimelineAfter  string // per-second samples from the trigger to the end of the diagnosis
}

// Render produces the Markdown report: the model's diagnosis followed by an
// appendix with every tool call and its (truncated) raw output, so readers
// can check the evidence themselves.
func Render(m Meta, r *agent.Result) string {
	var b strings.Builder
	health := strings.TrimSpace(m.Symptom) == "" && m.Trigger == ""
	if m.Trigger != "" {
		b.WriteString("# 性能诊断报告（监控触发）\n\n")
	} else if health {
		b.WriteString("# 性能体检报告\n\n")
	} else {
		b.WriteString("# 性能诊断报告\n\n")
	}
	fmt.Fprintf(&b, "| 项 | 值 |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| 时间 | %s |\n", r.Started.Format("2006-01-02 15:04:05 MST"))
	if m.Host != "" {
		fmt.Fprintf(&b, "| 主机 | %s |\n", m.Host)
	}
	if m.Kernel != "" {
		fmt.Fprintf(&b, "| 内核 | %s |\n", m.Kernel)
	}
	if m.Trigger != "" {
		fmt.Fprintf(&b, "| 触发 | %s %s |\n", m.TriggerAt.Format("15:04:05"), cell(m.Trigger))
	}
	if health {
		b.WriteString("| 模式 | 体检（未提供现象描述） |\n")
	} else if strings.TrimSpace(m.Symptom) != "" {
		fmt.Fprintf(&b, "| 现象 | %s |\n", cell(m.Symptom))
	}
	if m.PID > 0 {
		fmt.Fprintf(&b, "| 目标 PID | %d |\n", m.PID)
	}
	fmt.Fprintf(&b, "| 模型 | %s |\n", m.Model)
	initialCalls := 0
	for _, c := range r.Calls {
		if c.Round == 0 {
			initialCalls++
		}
	}
	fmt.Fprintf(&b, "| 轮次 / 工具调用 | %d / %d |\n", r.Turns, initialCalls)
	if len(r.FollowUps) > 0 {
		turns := 0
		for _, f := range r.FollowUps {
			turns += f.Turns
		}
		fmt.Fprintf(&b, "| 追问 | %d 次（%d 轮，%d 次工具调用） |\n", len(r.FollowUps), turns, len(r.Calls)-initialCalls)
	}
	fmt.Fprintf(&b, "| 耗时 | %s |\n", r.Finished.Sub(r.Started).Round(time.Second))
	fmt.Fprintf(&b, "| Tokens（输入 / 输出 / 缓存读） | %d / %d / %d |\n", r.Usage.Input, r.Usage.Output, r.Usage.CacheRead)
	b.WriteString("\n")

	if m.TimelineBefore != "" {
		b.WriteString("## 触发前的逐秒时间线\n\n")
		b.WriteString(fence(m.TimelineBefore))
		b.WriteString("\n## 诊断\n\n")
	}
	if r.Incomplete {
		b.WriteString("> ⚠️ 诊断未正常结束（输出上限或轮次预算耗尽），以下结论可能不完整。\n\n")
	}
	if strings.TrimSpace(r.Report) == "" {
		b.WriteString("_模型没有给出报告。_\n")
	} else {
		b.WriteString(r.Report)
		b.WriteString("\n")
	}

	for i, f := range r.FollowUps {
		fmt.Fprintf(&b, "\n---\n\n## 追问 %d：%s\n\n", i+1, cell(f.Question))
		fmt.Fprintf(&b, "_%s，%d 轮，%d 次工具调用，耗时 %s_\n\n",
			f.Started.Format("15:04:05"), f.Turns, f.Calls, f.Finished.Sub(f.Started).Round(time.Second))
		if f.Err != "" {
			fmt.Fprintf(&b, "> ⚠️ 追问未完成：%s\n\n", cell(f.Err))
		} else if f.Incomplete {
			b.WriteString("> ⚠️ 回答可能不完整（输出上限或轮次预算耗尽）。\n\n")
		}
		if strings.TrimSpace(f.Answer) != "" {
			b.WriteString(f.Answer + "\n")
		}
	}

	if m.TimelineAfter != "" {
		b.WriteString("\n---\n\n## 触发后的逐秒时间线\n\n诊断期间继续采样，可以看出异常是否已经恢复。\n\n")
		b.WriteString(fence(m.TimelineAfter))
	}

	if len(r.Calls) > 0 {
		b.WriteString("\n---\n\n## 附录：工具调用记录\n\n")
		b.WriteString("| # | 阶段 | 轮次 | 工具 | 参数 | 耗时 | 状态 |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		for i, c := range r.Calls {
			status := "ok"
			if c.IsError {
				status = "error"
			}
			fmt.Fprintf(&b, "| %d | %s | %d | `%s` | `%s` | %.1fs | %s |\n", i+1, phase(c.Round), c.Turn, c.Name, c.Input, c.Elapsed.Seconds(), status)
		}
		for i, c := range r.Calls {
			fmt.Fprintf(&b, "\n### %d. [%s] %s `%s`\n\n", i+1, phase(c.Round), c.Name, c.Input)
			b.WriteString(fence(c.Output))
		}
	}
	return b.String()
}

func phase(round int) string {
	if round == 0 {
		return "诊断"
	}
	return fmt.Sprintf("追问 %d", round)
}

func cell(s string) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")
	return strings.ReplaceAll(s, "|", "\\|")
}

// fence wraps text in a code fence longer than any backtick run inside it.
func fence(s string) string {
	n := 3
	for run, i := 0, 0; i < len(s); i++ {
		if s[i] == '`' {
			run++
			if run >= n {
				n = run + 1
			}
		} else {
			run = 0
		}
	}
	f := strings.Repeat("`", n)
	return f + "text\n" + strings.TrimRight(s, "\n") + "\n" + f + "\n"
}
