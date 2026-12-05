package eval

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type agg struct {
	name                   string
	runs, pass, fail, skip int
	errors                 int // infrastructure errors: not counted in runs
	judgeSum, judged       int
	seconds                float64
	tokens                 int64
	reasons                []string
}

func aggregate(results []Result) (map[string]*agg, []string) {
	m := map[string]*agg{}
	var order []string
	for _, r := range results {
		a := m[r.Scenario]
		if a == nil {
			a = &agg{name: r.Scenario}
			m[r.Scenario] = a
			order = append(order, r.Scenario)
		}
		if r.Status == "error" {
			a.errors++
			a.reasons = append(a.reasons, fmt.Sprintf("run %d: %s", r.Run, r.Reason))
			continue
		}
		if r.Status == "skip" {
			a.skip++
			a.reasons = append(a.reasons, r.Reason)
			continue
		}
		a.runs++
		if r.Status == "pass" {
			a.pass++
		} else {
			a.fail++
			if r.Reason != "" {
				a.reasons = append(a.reasons, fmt.Sprintf("run %d: %s", r.Run, r.Reason))
			}
		}
		if r.Judge >= 0 {
			a.judgeSum += r.Judge
			a.judged++
		}
		a.seconds += r.Seconds
		a.tokens += r.Tokens
	}
	return m, order
}

func (a *agg) judgeAvg() float64 {
	if a.judged == 0 {
		return -1
	}
	return float64(a.judgeSum) / float64(a.judged)
}

// Summary renders the run as Markdown, comparing with baseline when given.
func Summary(results, baseline []Result, header string) string {
	cur, order := aggregate(results)
	var base map[string]*agg
	if baseline != nil {
		base, _ = aggregate(baseline)
	}
	var b strings.Builder
	b.WriteString("# perfdiag eval results\n\n")
	if header != "" {
		b.WriteString(header + "\n\n")
	}

	total, passed, skipped, errs := 0, 0, 0, 0
	var secs float64
	var toks int64
	for _, n := range order {
		a := cur[n]
		total += a.runs
		passed += a.pass
		skipped += a.skip
		errs += a.errors
		secs += a.seconds
		toks += a.tokens
	}
	fmt.Fprintf(&b, "**Passed %d / %d**", passed, total)
	if skipped > 0 {
		fmt.Fprintf(&b, " (%d skipped)", skipped)
	}
	if errs > 0 {
		fmt.Fprintf(&b, "; ⚠️ %d runs errored (environment or API problems, not counted in the pass rate)", errs)
	}
	fmt.Fprintf(&b, "; diagnosis time %.0f min, %d tokens.\n\n", secs/60, toks)

	var regress, improve []string
	b.WriteString("| Scenario | Result | Judge (mean/10) | Time | Tokens | Notes |\n| --- | --- | --- | --- | --- | --- |\n")
	for _, n := range order {
		a := cur[n]
		res := "skipped"
		if a.errors > 0 && a.runs == 0 {
			res = "⚠️ error"
		}
		if a.runs > 0 {
			res = fmt.Sprintf("%d/%d", a.pass, a.runs)
			if a.pass == a.runs {
				res = "✅ " + res
			} else {
				res = "❌ " + res
			}
		}
		js := "-"
		if v := a.judgeAvg(); v >= 0 {
			js = fmt.Sprintf("%.1f", v)
		}
		if base != nil {
			if p := base[n]; p != nil && p.runs > 0 && a.runs > 0 {
				prevRate := float64(p.pass) / float64(p.runs)
				rate := float64(a.pass) / float64(a.runs)
				switch {
				case rate < prevRate:
					regress = append(regress, n)
					res += fmt.Sprintf(" (was %d/%d)", p.pass, p.runs)
				case rate > prevRate:
					improve = append(improve, n)
					res += fmt.Sprintf(" (was %d/%d)", p.pass, p.runs)
				}
				if pv, v := p.judgeAvg(), a.judgeAvg(); pv >= 0 && v >= 0 && v-pv <= -2 {
					js += fmt.Sprintf(" (was %.1f)", pv)
					if rate >= prevRate {
						regress = append(regress, n+" (judge score dropped)")
					}
				}
			}
		}
		avgSec, avgTok := 0.0, int64(0)
		if a.runs > 0 {
			avgSec, avgTok = a.seconds/float64(a.runs), a.tokens/int64(a.runs)
		}
		note := strings.Join(a.reasons, "<br>")
		fmt.Fprintf(&b, "| %s | %s | %s | %.0fs | %d | %s |\n", n, res, js, avgSec, avgTok, strings.ReplaceAll(note, "|", "\\|"))
	}
	if base != nil {
		b.WriteString("\n## Compared with the baseline\n\n")
		if len(regress) == 0 && len(improve) == 0 {
			b.WriteString("Same as the baseline: no regressions.\n")
		}
		if len(regress) > 0 {
			sort.Strings(regress)
			b.WriteString("**Regressions**: " + strings.Join(regress, ", ") + "\n\n")
		}
		if len(improve) > 0 {
			sort.Strings(improve)
			b.WriteString("Improvements: " + strings.Join(improve, ", ") + "\n")
		}
	}

	b.WriteString("\n## Runs\n\n| Scenario | Run | Status | Keywords | Expected tools | Judge | Turns/calls | Report | Judge note |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, r := range results {
		kw := "-"
		if len(r.Keywords) > 0 {
			hit := 0
			for _, k := range r.Keywords {
				if k {
					hit++
				}
			}
			kw = fmt.Sprintf("%d/%d", hit, len(r.Keywords))
		}
		tools := "-"
		if r.Status != "skip" && r.Status != "error" {
			tools = map[bool]string{true: "ok", false: "not called"}[r.ToolsOK]
		}
		j := "-"
		if r.Judge >= 0 {
			j = fmt.Sprintf("%d %s", r.Judge, r.Verdict)
		}
		rep := "-"
		if r.Report != "" {
			rep = "[" + r.Report + "](" + r.Report + ")"
		}
		fmt.Fprintf(&b, "| %s | %d | %s | %s | %s | %s | %d/%d | %s | %s |\n", r.Scenario, r.Run, r.Status, kw, tools, j, r.Turns, r.Calls, rep, strings.ReplaceAll(r.JudgeNote, "|", "\\|"))
	}
	return b.String()
}

// Regressions returns the scenarios whose pass rate dropped vs baseline.
func Regressions(results, baseline []Result) []string {
	cur, order := aggregate(results)
	base, _ := aggregate(baseline)
	var out []string
	for _, n := range order {
		a, p := cur[n], base[n]
		if p == nil || p.runs == 0 || a.runs == 0 {
			continue
		}
		if float64(a.pass)/float64(a.runs) < float64(p.pass)/float64(p.runs) {
			out = append(out, n)
		}
	}
	return out
}

// WriteSummary writes summary.md next to results.json.
func WriteSummary(dir string, results, baseline []Result, header string) (string, error) {
	path := filepath.Join(dir, "summary.md")
	return path, os.WriteFile(path, []byte(Summary(results, baseline, header)), 0o644)
}
