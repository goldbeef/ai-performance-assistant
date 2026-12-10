// Package eval runs fault-injection scenarios against the diagnosis agent
// and scores the reports, so changes to prompts and tools can be checked for
// regressions.
//
// A scenario is a bash file. Its header is a block of "# key: value" lines:
//
//	# description: one line for humans
//	# symptom: what the user tells perfdiag ({pid} and {func} placeholders)
//	# root_cause: the injected fault, for the judge model (repeatable)
//	# expect: kw1|kw2|regexp    (repeatable; each line must match the report)
//	# tools: t1|t2              (at least one must be called)
//	# pid: <pgrep -f pattern>   (passed as -pid and to {pid})
//	# requires: cmd1 cmd2       (skip the scenario when missing)
//	# warmup: seconds           (wait after setup before diagnosing)
//	# ready: seconds            (setup signals when its fault is running; see below)
//
// The body defines setup() (starts the fault and keeps running; it is killed
// with its process group afterwards) and teardown() (undoes system changes;
// always runs).
//
// Setup that prepares data first (writes scratch files, fills caches) cannot
// know how long that takes: seconds on a fast disk, minutes on a slow one.
// Such a scenario declares "# ready: N" and creates the file named by the
// READY_FILE environment variable once the fault is running; the warmup
// starts then, or after N seconds at most.
package eval

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// LabURL is where the scenarios live: perfdiag ships none of its own.
const LabURL = "https://github.com/goldbeef/linux-performance-lab"

// ResolveDir picks the scenario directory: dir when given, otherwise
// $LAB_ROOT/scenarios. Lab scenarios source $LAB_ROOT/lib/scenario.sh, so
// labRoot is also returned when LAB_ROOT is unset but dir sits in a lab
// checkout (<lab>/scenarios next to <lab>/lib/scenario.sh); the caller exports
// it for setup and teardown.
func ResolveDir(dir string) (scenarioDir, labRoot string, err error) {
	env := os.Getenv("LAB_ROOT")
	if dir == "" {
		if env == "" {
			return "", "", fmt.Errorf("no scenarios: pass -scenarios <dir>, or set LAB_ROOT to a linux-performance-lab checkout (%s)", LabURL)
		}
		dir = filepath.Join(env, "scenarios")
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return "", "", fmt.Errorf("scenario directory %s: not found", dir)
	}
	if env == "" {
		if abs, err := filepath.Abs(dir); err == nil {
			if root := filepath.Dir(abs); fileExists(filepath.Join(root, "lib", "scenario.sh")) {
				labRoot = root
			}
		}
	}
	return dir, labRoot, nil
}

func fileExists(p string) bool { st, err := os.Stat(p); return err == nil && !st.IsDir() }

// Scenario is one fault-injection case.
type Scenario struct {
	Name        string
	Description string
	Symptom     string
	RootCause   string
	Expect      []*regexp.Regexp
	ExpectRaw   []string
	Tools       []string
	PIDPattern  string
	Requires    []string
	Warmup      time.Duration
	Ready       time.Duration // 0: setup does not signal readiness
	Script      string
}

var headerRe = regexp.MustCompile(`^#\s*([a-z_]+):\s?(.*)$`)

// Parse reads a scenario file.
func Parse(name, content string) (Scenario, error) {
	sc := Scenario{Name: name, Script: content, Warmup: 3 * time.Second}
	var causes []string
	for _, line := range strings.Split(content, "\n") {
		if !strings.HasPrefix(line, "#") {
			break
		}
		m := headerRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		v := strings.TrimSpace(m[2])
		switch m[1] {
		case "description":
			sc.Description = v
		case "symptom":
			sc.Symptom = v
		case "root_cause":
			causes = append(causes, v)
		case "expect":
			re, err := regexp.Compile("(?i)" + v)
			if err != nil {
				return sc, fmt.Errorf("%s: bad expect %q: %v", name, v, err)
			}
			sc.Expect = append(sc.Expect, re)
			sc.ExpectRaw = append(sc.ExpectRaw, v)
		case "tools":
			sc.Tools = strings.Split(v, "|")
		case "pid":
			sc.PIDPattern = v
		case "requires":
			sc.Requires = strings.Fields(v)
		case "ready":
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return sc, fmt.Errorf("%s: bad ready %q", name, v)
			}
			sc.Ready = time.Duration(n) * time.Second
		case "warmup":
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return sc, fmt.Errorf("%s: bad warmup %q", name, v)
			}
			sc.Warmup = time.Duration(n) * time.Second
		default:
			return sc, fmt.Errorf("%s: unknown header key %q", name, m[1])
		}
	}
	sc.RootCause = strings.Join(causes, " ")
	if sc.RootCause == "" {
		return sc, fmt.Errorf("%s: missing root_cause", name)
	}
	if len(sc.Expect) == 0 {
		return sc, fmt.Errorf("%s: needs at least one expect line", name)
	}
	if !strings.Contains(content, "setup()") || !strings.Contains(content, "teardown()") {
		return sc, fmt.Errorf("%s: must define setup() and teardown()", name)
	}
	if strings.Contains(sc.Symptom, "{pid}") && sc.PIDPattern == "" {
		return sc, fmt.Errorf("%s: symptom uses {pid} but there is no pid: line", name)
	}
	return sc, nil
}

// Load reads every *.sh scenario in fsys, sorted by name.
func Load(fsys fs.FS) ([]Scenario, error) {
	files, err := fs.Glob(fsys, "*.sh")
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var out []Scenario
	for _, f := range files {
		data, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, err
		}
		sc, err := Parse(strings.TrimSuffix(path.Base(f), ".sh"), string(data))
		if err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no *.sh scenarios found")
	}
	// The no-fault baseline runs first, on the cleanest host state.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name == "healthy" && out[j].Name != "healthy" })
	return out, nil
}

// placeholderRe matches {name} in symptoms and root causes.
var placeholderRe = regexp.MustCompile(`\{([a-z_]+)\}`)

// Placeholders lists the {name} placeholders used by the scenario.
func (sc Scenario) Placeholders() []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range placeholderRe.FindAllStringSubmatch(sc.Symptom+" "+sc.RootCause, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

// Fill substitutes placeholder values.
func Fill(s string, vals map[string]string) string {
	return placeholderRe.ReplaceAllStringFunc(s, func(m string) string {
		if v, ok := vals[m[1:len(m)-1]]; ok {
			return v
		}
		return m
	})
}
