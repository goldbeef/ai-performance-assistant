package tools

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const limitsFmt = "Limit                     Soft Limit           Hard Limit           Units     \n" +
	"Max processes             15237                15237                processes \n" +
	"Max open files            %s                %s              files     \n"

func fakeFDProc(t *testing.T, env *Env, pid, comm string, fdsize int, soft, hard string, targets map[string]int) {
	t.Helper()
	writeFile(t, env.ProcRoot, pid+"/comm", comm+"\n")
	writeFile(t, env.ProcRoot, pid+"/status", "Name:\t"+comm+"\nFDSize:\t"+strconv.Itoa(fdsize)+"\nThreads:\t1\n")
	writeFile(t, env.ProcRoot, pid+"/limits", strings.Replace(strings.Replace(limitsFmt, "%s", soft, 1), "%s", hard, 1))
	dir := filepath.Join(env.ProcRoot, pid, "fd")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	n := 0
	for target, k := range targets {
		for i := 0; i < k; i++ {
			if err := os.Symlink(target, filepath.Join(dir, strconv.Itoa(n))); err != nil {
				t.Fatal(err)
			}
			n++
		}
	}
}

func TestNofileLimit(t *testing.T) {
	soft, hard, ok := nofileLimit(strings.Replace(strings.Replace(limitsFmt, "%s", "1024", 1), "%s", "1048576", 1))
	if !ok || soft != 1024 || hard != "1048576" {
		t.Fatalf("got %d %q %v", soft, hard, ok)
	}
	if soft, _, ok := nofileLimit("Max open files            unlimited            unlimited            files\n"); !ok || soft != -1 {
		t.Fatalf("unlimited: %d %v", soft, ok)
	}
}

func TestFDLimitProcs(t *testing.T) {
	env := testEnv(t, &fakeRunner{out: map[string]CmdResult{}})
	writeFile(t, env.ProcRoot, "sys/fs/file-nr", "2400\t0\t9223372036854775807\n")
	fakeFDProc(t, env, "42", "lab-fdleak", 1024, "1024", "1048576",
		map[string]int{"/var/tmp/lab/session.log": 1017, "socket:[123]": 2, "/dev/null": 3, "anon_inode:[eventpoll]": 2})
	fakeFDProc(t, env, "7", "sshd", 64, "1024", "1048576", map[string]int{"/dev/null": 3})
	fakeFDProc(t, env, "8", "nginx", 1024, "65536", "65536", map[string]int{"socket:[1]": 900})
	fakeFDProc(t, env, "9", "busy", 512, "512", "512", map[string]int{"/etc/hosts": 300}) // 59%: under 80%

	old := throttleWindow
	throttleWindow = 200 * time.Millisecond
	defer func() { throttleWindow = old }()
	out := fdLimitProcs(context.Background(), env)
	for _, want := range []string{
		"host-wide: 2400 file handles open of fs.file-max 9223372036854775807 (0.0%)",
		"lab-fdleak(42): 1024 open fds, soft limit 1024 (hard 1048576), 100%, no growth in the window; AT the limit",
		"fds point to: 1017 × /var/tmp/lab/session.log, 3 × /dev/null, 2 × anon_inode:eventpoll, 2 × socket",
		"[warn] a process at RLIMIT_NOFILE",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	for _, not := range []string{"sshd", "nginx", "busy", "ENFILE"} {
		if strings.Contains(out, not) {
			t.Errorf("%s must not be listed:\n%s", not, out)
		}
	}
}

func TestFDLimitProcsNoneAndFileMax(t *testing.T) {
	env := testEnv(t, &fakeRunner{out: map[string]CmdResult{}})
	writeFile(t, env.ProcRoot, "sys/fs/file-nr", "9000\t0\t10000\n")
	old := throttleWindow
	throttleWindow = time.Millisecond
	defer func() { throttleWindow = old }()
	out := fdLimitProcs(context.Background(), env)
	if !strings.Contains(out, "none") || !strings.Contains(out, "(90.0%)") || !strings.Contains(out, "[warn] near fs.file-max") {
		t.Errorf("got:\n%s", out)
	}
}
