package eval

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseReady(t *testing.T) {
	base := "# root_cause: x\n# expect: y\n%s\nsetup() { :; }\nteardown() { :; }\n"
	sc, err := Parse("a", strings.Replace(base, "%s", "# ready: 900", 1))
	if err != nil || sc.Ready != 900*time.Second {
		t.Fatalf("ready: 900 -> %v, %v", sc.Ready, err)
	}
	sc, err = Parse("b", strings.Replace(base, "%s", "#", 1))
	if err != nil || sc.Ready != 0 {
		t.Fatalf("no ready line -> %v, %v", sc.Ready, err)
	}
	for _, bad := range []string{"# ready: 0", "# ready: soon"} {
		if _, err := Parse("c", strings.Replace(base, "%s", bad, 1)); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

func TestWaitReady(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "ready")

	// Signalled after a moment.
	go func() { time.Sleep(200 * time.Millisecond); os.WriteFile(file, nil, 0o644) }()
	if err := waitReady(ctx, file, 5*time.Second, make(chan error, 1)); err != nil {
		t.Fatalf("signalled: %v", err)
	}

	// Never signalled.
	os.Remove(file)
	if err := waitReady(ctx, file, 700*time.Millisecond, make(chan error, 1)); err == nil {
		t.Fatal("never signalled: want a timeout")
	}

	// Setup exits first; the exit must stay in the channel for killGroup.
	done := make(chan error, 1)
	done <- errors.New("exit status 1")
	if err := waitReady(ctx, file, 5*time.Second, done); err == nil || !strings.Contains(err.Error(), "exited") {
		t.Fatalf("setup exited: %v", err)
	}
	if len(done) != 1 {
		t.Fatal("setup's exit was not put back")
	}
}
