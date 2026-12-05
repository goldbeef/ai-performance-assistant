package tools

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Command describes one fixed, read-only invocation. Args never contain
// free-form text from the model: only validated integers are interpolated.
type Command struct {
	// Names are candidate binaries, tried in order (e.g. "runqlat-bpfcc",
	// "/usr/share/bcc/tools/runqlat"). Absolute paths are checked directly,
	// bare names are looked up in PATH.
	Names []string
	Args  []string
	// StopAfter sends SIGINT after this long, for tracers that run until
	// interrupted and print their summary on exit (e.g. tcpretrans -c).
	StopAfter time.Duration
	// Timeout is the hard limit; the process is killed when it expires.
	Timeout time.Duration
}

// CmdResult is the raw outcome of running a Command.
type CmdResult struct {
	Path        string
	Args        []string
	Stdout      string
	Stderr      string
	ExitCode    int
	Elapsed     time.Duration
	Interrupted bool // stopped by StopAfter (expected, not an error)
	TimedOut    bool // killed by Timeout
}

// ErrNotFound is returned when none of a command's candidate binaries exist.
var ErrNotFound = errors.New("command not found")

// Runner executes commands. ExecRunner is the real implementation; tests
// substitute a fake.
type Runner interface {
	Run(ctx context.Context, c Command) (CmdResult, error)
}

// maxCapture bounds how much of a command's output is kept in memory.
const maxCapture = 4 << 20

// ExecRunner runs commands on the local host without a shell.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, c Command) (CmdResult, error) {
	path, err := resolve(c.Names)
	if err != nil {
		return CmdResult{}, err
	}
	if c.Timeout <= 0 {
		c.Timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, path, c.Args...)
	// Stable, parseable output from sysstat/procps regardless of user locale.
	cmd.Env = append(os.Environ(), "LC_ALL=C", "S_TIME_FORMAT=ISO", "S_COLORS=never")
	cmd.Stdin = nil
	var stdout, stderr cappedBuffer
	stdout.max, stderr.max = maxCapture, maxCapture/4
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = 3 * time.Second

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return CmdResult{}, fmt.Errorf("start %s: %w", path, err)
	}
	var interruptedFlag atomic.Bool
	if c.StopAfter > 0 {
		t := time.AfterFunc(c.StopAfter, func() {
			interruptedFlag.Store(true)
			_ = cmd.Process.Signal(syscall.SIGINT)
		})
		defer t.Stop()
	}
	waitErr := cmd.Wait()
	interrupted := interruptedFlag.Load()

	res := CmdResult{
		Path:        path,
		Args:        c.Args,
		Stdout:      stdout.String(),
		Stderr:      stderr.String(),
		Elapsed:     time.Since(start),
		Interrupted: interrupted,
		TimedOut:    ctx.Err() == context.DeadlineExceeded,
	}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	if waitErr != nil && !res.TimedOut && !interrupted {
		var ee *exec.ExitError
		if !errors.As(waitErr, &ee) {
			return res, waitErr
		}
	}
	return res, nil
}

func resolve(names []string) (string, error) {
	for _, n := range names {
		if filepath.IsAbs(n) {
			if st, err := os.Stat(n); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
				return n, nil
			}
			continue
		}
		if p, err := exec.LookPath(n); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("%w: tried %s", ErrNotFound, strings.Join(names, ", "))
}

type cappedBuffer struct {
	bytes.Buffer
	max     int
	dropped int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	room := b.max - b.Len()
	if room <= 0 {
		b.dropped += len(p)
		return len(p), nil
	}
	if len(p) > room {
		b.Buffer.Write(p[:room])
		b.dropped += len(p) - room
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

// Truncate shortens s to at most max bytes, cutting on line boundaries and
// keeping headFrac of the budget from the start and the rest from the end.
// A marker line records how much was dropped.
func Truncate(s string, max int, headFrac float64) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	if headFrac < 0 {
		headFrac = 0
	}
	if headFrac > 1 {
		headFrac = 1
	}
	headBudget := int(float64(max) * headFrac)
	tailBudget := max - headBudget

	head := s[:headBudget]
	if i := strings.LastIndexByte(head, '\n'); i >= 0 {
		head = head[:i+1]
	}
	tail := s[len(s)-tailBudget:]
	if i := strings.IndexByte(tail, '\n'); i >= 0 && i < len(tail)-1 {
		tail = tail[i+1:]
	}
	omitted := s[len(head) : len(s)-len(tail)]
	marker := fmt.Sprintf("[... truncated %d bytes, %d lines ...]\n", len(omitted), strings.Count(omitted, "\n"))
	if head != "" && !strings.HasSuffix(head, "\n") {
		head += "\n"
	}
	return head + marker + tail
}

// tailLines returns the last n lines of s.
func tailLines(s string, n int) string {
	s = strings.TrimRight(s, "\n")
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n") + "\n"
}

var dmesgTimeRe = regexp.MustCompile(`^\[(\w{3} \w{3} [ \d]\d \d{2}:\d{2}:\d{2} \d{4})\]`)

// dmesgSince keeps `dmesg -T` lines stamped at or after since; lines without
// a timestamp follow the previous line. It returns the kept text and the
// number of dropped lines.
func dmesgSince(out string, since time.Time) (string, int) {
	var keep []string
	hidden, keepCur := 0, true
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if m := dmesgTimeRe.FindStringSubmatch(line); m != nil {
			if t, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", m[1], since.Location()); err == nil {
				keepCur = !t.Before(since.Truncate(time.Second))
			}
		}
		if keepCur {
			keep = append(keep, line)
		} else if line != "" {
			hidden++
		}
	}
	if len(keep) == 0 {
		return "", hidden
	}
	return strings.Join(keep, "\n") + "\n", hidden
}
