package eval

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/goldbeef/ai-performance-assistant/internal/agent"
	"github.com/goldbeef/ai-performance-assistant/internal/llm"
)

// labScenarios finds a linux-performance-lab checkout: $LAB_ROOT, or a
// sibling of this repository. The scenarios live there.
func labScenarios(t *testing.T) string {
	t.Helper()
	for _, root := range []string{os.Getenv("LAB_ROOT"), filepath.Join("..", "..", "..", "linux-performance-lab")} {
		if root == "" {
			continue
		}
		if dir := filepath.Join(root, "scenarios"); fileExists(filepath.Join(root, "lib", "scenario.sh")) {
			return dir
		}
	}
	t.Skip("no linux-performance-lab checkout (set LAB_ROOT)")
	return ""
}

// The lab's scenarios must keep parsing with this eval: the header format is
// shared between the two repositories.
func TestLabScenariosParse(t *testing.T) {
	scs, err := Load(os.DirFS(labScenarios(t)))
	if err != nil {
		t.Fatal(err)
	}
	if len(scs) < 30 {
		t.Errorf("only %d lab scenarios", len(scs))
	}
	names := map[string]bool{}
	for _, sc := range scs {
		names[sc.Name] = true
		if sc.Description == "" {
			t.Errorf("%s: no description", sc.Name)
		}
		if out, err := exec.Command("bash", "-n", "-c", sc.Script).CombinedOutput(); err != nil {
			t.Errorf("%s: bash syntax: %s", sc.Name, out)
		}
	}
	if !names["healthy"] {
		t.Error("the no-fault baseline (false-positive check) must exist")
	}
}

func TestResolveDir(t *testing.T) {
	lab := t.TempDir()
	os.MkdirAll(filepath.Join(lab, "lib"), 0o755)
	os.MkdirAll(filepath.Join(lab, "scenarios"), 0o755)
	os.WriteFile(filepath.Join(lab, "lib", "scenario.sh"), nil, 0o644)

	t.Setenv("LAB_ROOT", "")
	if _, _, err := ResolveDir(""); err == nil || !strings.Contains(err.Error(), "linux-performance-lab") {
		t.Errorf("no dir, no LAB_ROOT: %v", err)
	}
	dir, root, err := ResolveDir(filepath.Join(lab, "scenarios"))
	if err != nil || dir != filepath.Join(lab, "scenarios") || root != lab {
		t.Errorf("lab dir without LAB_ROOT: %s %s %v (want LAB_ROOT derived)", dir, root, err)
	}
	other := t.TempDir()
	if _, root, err := ResolveDir(other); err != nil || root != "" {
		t.Errorf("plain dir: root %q, %v", root, err)
	}
	if _, _, err := ResolveDir(filepath.Join(other, "missing")); err == nil {
		t.Error("missing dir: want an error")
	}

	t.Setenv("LAB_ROOT", lab)
	if dir, root, err := ResolveDir(""); err != nil || dir != filepath.Join(lab, "scenarios") || root != "" {
		t.Errorf("LAB_ROOT set: %s %q %v", dir, root, err)
	}
}

func TestParseErrors(t *testing.T) {
	ok := "# root_cause: x\n# expect: y\nsetup() { :; }\nteardown() { :; }\n"
	for name, content := range map[string]string{
		"no cause":   "# expect: y\nsetup() { :; }\nteardown() { :; }\n",
		"no expect":  "# root_cause: x\nsetup() { :; }\nteardown() { :; }\n",
		"no funcs":   "# root_cause: x\n# expect: y\n",
		"bad key":    "# rootcause: x\n" + ok,
		"bad regexp": "# root_cause: x\n# expect: (\nsetup() { :; }\nteardown() { :; }\n",
		"pid":        "# symptom: slow {pid}\n" + ok,
	} {
		if _, err := Parse(name, content); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	sc, err := Parse("x", "# symptom: send to {dead_ip} from {pid}\n# pid: foo\n"+ok)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(sc.Placeholders(), ","); got != "dead_ip,pid" {
		t.Errorf("placeholders = %s", got)
	}
	if got := Fill(sc.Symptom, map[string]string{"dead_ip": "10.0.0.250", "pid": "42"}); got != "send to 10.0.0.250 from 42" {
		t.Errorf("Fill = %s", got)
	}
}

type fakeConv struct{ text string }

func (c *fakeConv) Next(context.Context, bool) (*llm.Turn, error) {
	return &llm.Turn{Text: c.text}, nil
}
func (c *fakeConv) AddToolResults([]llm.ToolResult, string) {}
func (c *fakeConv) AddUserMessage(string)                   {}

type fakeJudge struct {
	text string
	seen []string
}

func (f *fakeJudge) Name() string  { return "fake" }
func (f *fakeJudge) Model() string { return "judge" }
func (f *fakeJudge) Start(system, user string, _ []llm.ToolSpec) llm.Conversation {
	f.seen = append(f.seen, user)
	return &fakeConv{text: f.text}
}

func TestRun(t *testing.T) {
	work := t.TempDir()
	marker := filepath.Join(work, "teardown-ran")
	child := filepath.Join(work, "child-alive")
	scs := fstest.MapFS{
		"good.sh": {Data: []byte(`# description: d
# symptom: logs sent to {target} never arrive
# root_cause: neighbour {target} does not answer ARP
# expect: ARP|neighbour
# expect: NEIGH_FAILED
# tools: drop_reasons
# warmup: 0
target() { echo 10.0.0.250; }
setup() { ( while true; do touch ` + child + `; sleep 0.05; done ) & sleep 30; }
teardown() { echo ran >> ` + marker + `; }
`)},
		"early.sh": {Data: []byte(`# root_cause: x
# expect: y
# warmup: 1
setup() { exit 3; }
teardown() { echo ran >> ` + marker + `; }
`)},
		"skipped.sh": {Data: []byte(`# root_cause: x
# expect: y
# requires: definitely-not-installed-cmd
setup() { :; }
teardown() { echo never >> ` + marker + `; }
`)},
	}
	scenarios, err := Load(scs)
	if err != nil {
		t.Fatal(err)
	}
	var gotReq []agent.Request
	diag := func(_ context.Context, req agent.Request) (*agent.Result, error) {
		gotReq = append(gotReq, req)
		now := time.Now()
		return &agent.Result{
			Report: "### Summary\nARP resolution failed: NEIGH_FAILED 44/s", Turns: 2, Started: now, Finished: now.Add(time.Minute),
			Calls: []agent.ToolCall{{Name: "net_drops"}, {Name: "drop_reasons"}, {Name: "net_drops"}},
			Usage: agent.Usage{Input: 1000, Output: 200},
		}, nil
	}
	judge := &fakeJudge{text: "Sure:\n```json\n{\"score\": 9, \"verdict\": \"correct\", \"reason\": \"names ARP\"}\n```"}
	out := filepath.Join(work, "out")
	var starts []time.Time
	res, err := Run(context.Background(), Config{OutDir: out, Timeout: time.Minute, Diagnose: diag, Judge: judge,
		BeforeScenario: func(t time.Time) { starts = append(starts, t) }}, scenarios)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 3 {
		t.Fatalf("results: %+v", res)
	}
	early, good, skip := res[0], res[1], res[2]
	if len(starts) != 3 {
		t.Errorf("BeforeScenario called %d times", len(starts))
	}

	if good.Status != "pass" || good.Judge != 9 || !good.ToolsOK || good.Tokens != 1200 || strings.Join(good.Tools, ",") != "net_drops,drop_reasons" {
		t.Errorf("good: %+v", good)
	}
	if len(gotReq) != 1 || gotReq[0].Symptom != "logs sent to 10.0.0.250 never arrive" {
		t.Errorf("diagnose requests: %+v", gotReq)
	}
	if len(judge.seen) != 1 || !strings.Contains(judge.seen[0], "neighbour 10.0.0.250 does not answer ARP") {
		t.Errorf("judge input: %v", judge.seen)
	}
	if early.Status != "error" || !strings.Contains(early.Reason, "setup exited early") {
		t.Errorf("early: %+v", early)
	}
	if skip.Status != "skip" || !strings.Contains(skip.Reason, "definitely-not-installed-cmd") {
		t.Errorf("skip: %+v", skip)
	}
	data, _ := os.ReadFile(marker)
	if strings.Count(string(data), "ran") != 2 || strings.Contains(string(data), "never") {
		t.Errorf("teardown must run for every started scenario (incl. failed setup), not for skipped ones: %q", data)
	}
	// The background child of setup must be dead.
	st, _ := os.Stat(child)
	time.Sleep(200 * time.Millisecond)
	if st2, _ := os.Stat(child); st != nil && st2.ModTime().After(st.ModTime()) {
		t.Error("setup's background process survived")
	}
	for _, f := range []string{"results.json", "good-1.md", "good-1.setup.log"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	back, err := LoadResults(filepath.Join(out, "results.json"))
	if err != nil || len(back) != 3 {
		t.Errorf("LoadResults: %v %d", err, len(back))
	}
}

func TestScoring(t *testing.T) {
	sc, _ := Parse("s", "# root_cause: x\n# expect: conntrack\n# expect: table full|is full\n# tools: net_drops|drop_reasons\nsetup() { :; }\nteardown() { :; }\n")
	ar := &agent.Result{Report: "Conntrack table full", Calls: []agent.ToolCall{{Name: "vmstat"}}}
	var r Result
	score(&r, sc, ar)
	if !r.Keywords[0] || !r.Keywords[1] || r.ToolsOK {
		t.Errorf("score: %+v", r)
	}
	r.Judge = 5
	finish(&r, nil, true)
	if r.Status != "fail" || !strings.Contains(r.Reason, "expected tool not called") || !strings.Contains(r.Reason, "judge 5/10") {
		t.Errorf("finish: %+v", r)
	}

	ar.Report = "only mentions conntrack"
	r = Result{Judge: -1}
	score(&r, sc, ar)
	finish(&r, nil, false)
	if r.Status != "fail" || !strings.Contains(r.Reason, "missing keywords: table full|is full") {
		t.Errorf("missing keyword: %+v", r)
	}

	for _, bad := range []string{"no json", `{"score": 11}`, `{"score": "x"}`} {
		if _, err := parseJudgement(bad); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

func TestSummaryBaseline(t *testing.T) {
	base := []Result{
		{Scenario: "a", Run: 1, Status: "pass", Judge: 9},
		{Scenario: "b", Run: 1, Status: "fail", Judge: 3, Reason: "judge 3/10"},
		{Scenario: "c", Run: 1, Status: "pass", Judge: 10},
	}
	cur := []Result{
		{Scenario: "a", Run: 1, Status: "fail", Judge: 4, Reason: "judge 4/10", Report: "a-1.md"},
		{Scenario: "b", Run: 1, Status: "pass", Judge: 8},
		{Scenario: "c", Run: 1, Status: "pass", Judge: 7},
		{Scenario: "d", Run: 1, Status: "skip", Reason: "missing fio"},
	}
	s := Summary(cur, base, "hdr")
	for _, want := range []string{
		"**Passed 2 / 3** (1 skipped)",
		"| a | ❌ 0/1 (was 1/1) | 4.0 (was 9.0)",
		"| b | ✅ 1/1 (was 0/1) |",
		"**Regressions**: a, c (judge score dropped)",
		"Improvements: b",
		"| d | skipped |",
		"[a-1.md](a-1.md)",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("summary missing %q:\n%s", want, s)
		}
	}
	if got := strings.Join(Regressions(cur, base), ","); got != "a" {
		t.Errorf("Regressions = %s", got)
	}
}

func TestSettle(t *testing.T) {
	proc := t.TempDir()
	os.MkdirAll(filepath.Join(proc, "pressure"), 0o755)
	write := func(rel, s string) { os.WriteFile(filepath.Join(proc, rel), []byte(s), 0o644) }
	write("loadavg", "0.05 0.10 0.20 1/300 1234\n")
	write("pressure/cpu", "some avg10=40.00 avg60=53.17 avg300=20.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
	if hostQuiet(proc) {
		t.Error("PSI cpu avg60 53% is not quiet")
	}
	if _, quiet := settle(context.Background(), proc, 50*time.Millisecond); quiet {
		t.Error("settle must give up after maxWait")
	}
	write("pressure/cpu", "some avg10=0.00 avg60=2.00 avg300=20.00 total=1\n")
	if !hostQuiet(proc) {
		t.Error("avg60 2% with low load should be quiet")
	}
	write("loadavg", "999 1 1 1/300 1234\n")
	if hostQuiet(proc) {
		t.Error("high load average is not quiet")
	}
}

func TestHealthyRunsFirst(t *testing.T) {
	sc := "# root_cause: x\n# expect: y\nsetup() { :; }\nteardown() { :; }\n"
	scs, _ := Load(fstest.MapFS{"a.sh": {Data: []byte(sc)}, "healthy.sh": {Data: []byte(sc)}, "z.sh": {Data: []byte(sc)}})
	if scs[0].Name != "healthy" {
		t.Errorf("first scenario = %s", scs[0].Name)
	}
}

func TestRunAbortsOnAPIErrors(t *testing.T) {
	sc := func(n string) string {
		return "# root_cause: x\n# expect: y\n# warmup: 0\nsetup() { sleep 30; }\nteardown() { :; }\n"
	}
	scenarios, _ := Load(fstest.MapFS{"a.sh": {Data: []byte(sc("a"))}, "b.sh": {Data: []byte(sc("b"))}, "c.sh": {Data: []byte(sc("c"))}})
	calls := 0
	diag := func(context.Context, agent.Request) (*agent.Result, error) {
		calls++
		return &agent.Result{}, errors.New("openai: HTTP 429: You have no credits remaining")
	}
	res, err := Run(context.Background(), Config{OutDir: t.TempDir(), Timeout: time.Minute, Diagnose: diag}, scenarios)
	if err == nil || !strings.Contains(err.Error(), "check the model API key") {
		t.Fatalf("want abort, got %v", err)
	}
	if calls != 2 || len(res) != 2 || res[0].Status != "error" {
		t.Errorf("calls=%d results=%+v", calls, res)
	}
	s := Summary(res, []Result{{Scenario: "a", Run: 1, Status: "pass", Judge: 9}}, "")
	if !strings.Contains(s, "⚠️ 2 runs errored") || !strings.Contains(s, "| a | ⚠️ error |") || strings.Contains(s, "**Regressions**") {
		t.Errorf("errors must not count as failures or regressions:\n%s", s)
	}
	if len(Regressions(res, []Result{{Scenario: "a", Run: 1, Status: "pass"}})) != 0 {
		t.Error("errors are not regressions")
	}
}
