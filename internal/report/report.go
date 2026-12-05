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
		b.WriteString("# Performance Diagnosis Report (watch-triggered)\n\n")
	} else if health {
		b.WriteString("# Performance Health Check Report\n\n")
	} else {
		b.WriteString("# Performance Diagnosis Report\n\n")
	}
	fmt.Fprintf(&b, "| Item | Value |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| Time | %s |\n", r.Started.Format("2006-01-02 15:04:05 MST"))
	if m.Host != "" {
		fmt.Fprintf(&b, "| Host | %s |\n", m.Host)
	}
	if m.Kernel != "" {
		fmt.Fprintf(&b, "| Kernel | %s |\n", m.Kernel)
	}
	if m.Trigger != "" {
		fmt.Fprintf(&b, "| Trigger | %s %s |\n", m.TriggerAt.Format("15:04:05"), cell(m.Trigger))
	}
	if health {
		b.WriteString("| Mode | health check (no symptom given) |\n")
	} else if strings.TrimSpace(m.Symptom) != "" {
		fmt.Fprintf(&b, "| Symptom | %s |\n", cell(m.Symptom))
	}
	if m.PID > 0 {
		fmt.Fprintf(&b, "| Target PID | %d |\n", m.PID)
	}
	fmt.Fprintf(&b, "| Model | %s |\n", m.Model)
	initialCalls := 0
	for _, c := range r.Calls {
		if c.Round == 0 {
			initialCalls++
		}
	}
	fmt.Fprintf(&b, "| Turns / tool calls | %d / %d |\n", r.Turns, initialCalls)
	if len(r.FollowUps) > 0 {
		turns := 0
		for _, f := range r.FollowUps {
			turns += f.Turns
		}
		fmt.Fprintf(&b, "| Follow-ups | %d (%d turns, %d tool calls) |\n", len(r.FollowUps), turns, len(r.Calls)-initialCalls)
	}
	fmt.Fprintf(&b, "| Duration | %s |\n", r.Finished.Sub(r.Started).Round(time.Second))
	fmt.Fprintf(&b, "| Tokens (input / output / cache read) | %d / %d / %d |\n", r.Usage.Input, r.Usage.Output, r.Usage.CacheRead)
	b.WriteString("\n")

	if m.TimelineBefore != "" {
		b.WriteString("## Per-second timeline before the trigger\n\n")
		b.WriteString(fence(m.TimelineBefore))
		b.WriteString("\n## Diagnosis\n\n")
	}
	if r.Incomplete {
		b.WriteString("> ⚠️ The diagnosis did not finish normally (output limit or turn budget reached); the conclusions below may be incomplete.\n\n")
	}
	if strings.TrimSpace(r.Report) == "" {
		b.WriteString("_The model did not produce a report._\n")
	} else {
		b.WriteString(r.Report)
		b.WriteString("\n")
	}

	for i, f := range r.FollowUps {
		fmt.Fprintf(&b, "\n---\n\n## Follow-up %d: %s\n\n", i+1, cell(f.Question))
		fmt.Fprintf(&b, "_%s, %d turns, %d tool calls, took %s_\n\n",
			f.Started.Format("15:04:05"), f.Turns, f.Calls, f.Finished.Sub(f.Started).Round(time.Second))
		if f.Err != "" {
			fmt.Fprintf(&b, "> ⚠️ Follow-up did not finish: %s\n\n", cell(f.Err))
		} else if f.Incomplete {
			b.WriteString("> ⚠️ The answer may be incomplete (output limit or turn budget reached).\n\n")
		}
		if strings.TrimSpace(f.Answer) != "" {
			b.WriteString(f.Answer + "\n")
		}
	}

	if m.TimelineAfter != "" {
		b.WriteString("\n---\n\n## Per-second timeline after the trigger\n\nSampling continued during the diagnosis, showing whether the anomaly cleared.\n\n")
		b.WriteString(fence(m.TimelineAfter))
	}

	if len(r.Calls) > 0 {
		b.WriteString("\n---\n\n## Appendix: tool calls\n\n")
		b.WriteString("| # | Phase | Turn | Tool | Input | Duration | Status |\n| --- | --- | --- | --- | --- | --- | --- |\n")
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
		return "diagnosis"
	}
	return fmt.Sprintf("follow-up %d", round)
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
