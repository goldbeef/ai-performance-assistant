package watch

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/goldbeef/ai-performance-assistant/internal/tools"
)

// Event is a rule that fired.
type Event struct {
	Rule   Rule
	At     time.Time
	Value  float64
	Before []Point // history up to and including the triggering sample
}

// Describe renders the event in one line.
func (ev Event) Describe() string {
	m := metricInfo(ev.Rule.Metric)
	return fmt.Sprintf("%s: %s (%s = %s%s; rule %s)", ev.Rule.Name, ev.Rule.Desc, ev.Rule.Metric, fmtNum(ev.Value), m.Unit, ev.Rule.Condition())
}

// Watcher samples counters every Interval and sends an Event each time a
// rule's condition becomes true (once per episode: the rule re-arms when the
// condition clears).
type Watcher struct {
	Env      *tools.Env
	Rules    []Rule
	Interval time.Duration
	Keep     int // points kept in history
	Before   int // points attached to an event

	mu      sync.Mutex
	history []Point
	streak  []int // consecutive breaching samples per rule
}

// Run samples until ctx ends. Events are sent without blocking: if nobody
// is receiving, the event is dropped (the caller decides what to do while busy).
func (w *Watcher) Run(ctx context.Context, events chan<- Event) error {
	if w.Interval <= 0 {
		w.Interval = time.Second
	}
	w.streak = make([]int, len(w.Rules))
	prev := readSnapshot(w.Env)
	t := time.NewTicker(w.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
		cur := readSnapshot(w.Env)
		p := derive(prev, cur)
		prev = cur
		for _, ev := range w.observe(p) {
			select {
			case events <- ev:
			default:
			}
		}
	}
}

// observe records a point and returns the rules that fired on it. A rule
// fires when its condition has held for exactly Sustain samples, so it fires
// once per episode and re-arms when the condition clears.
func (w *Watcher) observe(p Point) []Event {
	if len(w.streak) != len(w.Rules) {
		w.streak = make([]int, len(w.Rules))
	}
	if w.Before <= 0 {
		w.Before = 60
	}
	w.add(p)
	var out []Event
	for i, r := range w.Rules {
		if r.Disabled {
			continue
		}
		v, ok := p.M[r.Metric]
		if !ok || !r.breached(v) {
			w.streak[i] = 0
			continue
		}
		w.streak[i]++
		if w.streak[i] == r.Sustain {
			out = append(out, Event{Rule: r, At: p.At, Value: v, Before: w.Last(w.Before)})
		}
	}
	return out
}

func (w *Watcher) add(p Point) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.Keep <= 0 {
		w.Keep = 600
	}
	w.history = append(w.history, p)
	if len(w.history) > w.Keep {
		w.history = append([]Point(nil), w.history[len(w.history)-w.Keep:]...)
	}
}

// Last returns the most recent n points.
func (w *Watcher) Last(n int) []Point {
	w.mu.Lock()
	defer w.mu.Unlock()
	if n > len(w.history) {
		n = len(w.history)
	}
	return append([]Point(nil), w.history[len(w.history)-n:]...)
}

// Since returns the points after t.
func (w *Watcher) Since(t time.Time) []Point {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []Point
	for _, p := range w.history {
		if p.At.After(t) {
			out = append(out, p)
		}
	}
	return out
}

// coreColumns are always shown in timelines.
var coreColumns = []string{"cpu_util", "cpu_iowait", "psi_cpu", "psi_mem", "psi_io", "mem_avail"}

// Timeline renders points as a table: the core columns plus every other
// metric that was non-zero in the window, and the highlighted metric. The
// row at mark (if any) is flagged. Long timelines keep at most maxRows rows,
// sampled evenly, always including the marked row.
func Timeline(points []Point, highlight string, mark time.Time, maxRows int) string {
	if len(points) == 0 {
		return "(no samples)\n"
	}
	cols := append([]string(nil), coreColumns...)
	seen := map[string]bool{}
	for _, c := range cols {
		seen[c] = true
	}
	for _, m := range Metrics {
		if seen[m.Key] {
			continue
		}
		for _, p := range points {
			if p.M[m.Key] > 0 || m.Key == highlight {
				cols = append(cols, m.Key)
				seen[m.Key] = true
				break
			}
		}
	}
	rows := points
	if maxRows > 0 && len(points) > maxRows {
		step := (len(points) + maxRows - 1) / maxRows
		rows = nil
		for i, p := range points {
			if i%step == 0 || p.At.Equal(mark) || i == len(points)-1 {
				rows = append(rows, p)
			}
		}
	}
	var b strings.Builder
	b.WriteString("TIME    ")
	for _, c := range cols {
		fmt.Fprintf(&b, " %*s", width(c), c)
	}
	b.WriteString("\n")
	for _, p := range rows {
		b.WriteString(p.At.Format("15:04:05"))
		for _, c := range cols {
			v, ok := p.M[c]
			s := "-"
			if ok {
				s = fmtNum(round1(v))
			}
			fmt.Fprintf(&b, " %*s", width(c), s)
		}
		if p.At.Equal(mark) {
			b.WriteString("  <== trigger")
		}
		b.WriteString("\n")
	}
	if len(rows) < len(points) {
		fmt.Fprintf(&b, "(%d of %d one-second samples shown)\n", len(rows), len(points))
	}
	return b.String()
}

func width(col string) int { return max(len(col), 6) }

func round1(v float64) float64 {
	if v >= 10 {
		return float64(int64(v + 0.5))
	}
	return float64(int64(v*10+0.5)) / 10
}
