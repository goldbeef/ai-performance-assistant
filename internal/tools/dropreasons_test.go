package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// seqRunner returns results in call order and records the commands.
type seqRunner struct {
	calls []Command
	res   []CmdResult
}

func (s *seqRunner) Run(_ context.Context, c Command) (CmdResult, error) {
	s.calls = append(s.calls, c)
	r := s.res[min(len(s.calls), len(s.res))-1]
	r.Path, r.Args = "/usr/bin/"+c.Names[0], c.Args
	return r, nil
}

// Trimmed from a 6.8 kernel.
const kfreeSkbFormat68 = `name: kfree_skb
ID: 1634
format:
	field:void * skbaddr;	offset:8;	size:8;	signed:0;
	field:void * location;	offset:16;	size:8;	signed:0;
	field:unsigned short protocol;	offset:24;	size:2;	signed:0;
	field:enum skb_drop_reason reason;	offset:28;	size:4;	signed:0;

print fmt: "skbaddr=%p protocol=%u location=%pS reason: %s", REC->skbaddr, REC->protocol, REC->location, __print_symbolic(REC->reason, { 2, "NOT_SPECIFIED" }, { 3, "NO_SOCKET" }, { 4, "SOCKET_CLOSE" }, { 5, "SOCKET_FILTER" }, { 6, "SOCKET_RCVBUFF" }, { 1, "CONSUMED" }, { 10, "NETFILTER_DROP" }, { 77, "NEIGH_FAILED" })
`

const kfreeSkbFormatOld = `name: kfree_skb
format:
	field:void * skbaddr;	offset:8;	size:8;	signed:0;
	field:void * location;	offset:16;	size:8;	signed:0;
	field:unsigned short protocol;	offset:24;	size:2;	signed:0;

print fmt: "skbaddr=%p protocol=%u location=%p", REC->skbaddr, REC->protocol, REC->location
`

func dropEnv(t *testing.T, r Runner, format string) *Env {
	env := testEnv(t, r)
	if format != "" {
		dir := filepath.Join(env.SysRoot, "kernel", "tracing", "events", "skb", "kfree_skb")
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "format"), []byte(format), 0o644)
	}
	return env
}

func runDropReasons(t *testing.T, env *Env, in string) string {
	t.Helper()
	r := NewRegistry(env, Options{}).Execute(context.Background(), "drop_reasons", json.RawMessage(in))
	if r.IsError {
		t.Fatal(r.Output)
	}
	return r.Output
}

func TestDropReasons(t *testing.T) {
	sr := &seqRunner{res: []CmdResult{{Stdout: `Attaching 2 probes...


@drop[3, __udp4_lib_rcv, 2048]: 5
@drop[2, sk_stream_kill_queues, 0]: 2
@drop[10, nf_hook_slow, 2048]: 40
@drop[10, nf_hook_slow, 34525]: 10
@drop[1, skb_release_data, 2048]: 100000
@drop[77, neigh_invalidate, 2048]: 3
@drop[6, udp_queue_rcv_one_skb, 2048]: 30000
@drop[99, some_new_func, 2048]: 50
`}}}
	env := dropEnv(t, sr, kfreeSkbFormat68)
	out := runDropReasons(t, env, `{"duration":10}`)
	script := strings.Join(sr.calls[0].Args, " ")
	if !strings.Contains(script, "(uint32)args->reason, ksym(args->location), args->protocol") || !strings.Contains(script, "interval:s:10") {
		t.Errorf("script: %s", script)
	}
	if strings.Contains(script, "enum skb_drop_reason {") {
		t.Error("enum declaration must only be added on retry")
	}
	wantAll(t, out,
		"30110 drops, 3011.0/s", // CONSUMED excluded
		"[warn] SOCKET_RCVBUFF 3000.0/s (30000 in 10s) in udp_queue_rcv_one_skb(30000): socket receive buffer full",
		"[warn] NETFILTER_DROP 5.0/s (50 in 10s) in nf_hook_slow(50): dropped by an iptables/nftables rule",
		"[warn] reason#99 5.0/s",
		"[info] NEIGH_FAILED: 3 drops in 10s in neigh_invalidate(3).",
		"NETFILTER_DROP 50 5.0 IPv4,IPv6 nf_hook_slow(50)",
		"NO_SOCKET: no socket for the destination port",
		"(usually harmless in small numbers)",
		"## Drops by kernel function",
		"udp_queue_rcv_one_skb 30000 SOCKET_RCVBUFF(30000)",
	)
	// Harmless reasons at low rates do not become signals.
	sig := out[strings.Index(out, "## Signals"):strings.Index(out, "## Drops by reason")]
	if strings.Contains(sig, "NO_SOCKET") || strings.Contains(sig, "NOT_SPECIFIED") || strings.Contains(out, "CONSUMED") {
		t.Errorf("signals:\n%s", sig)
	}
	if strings.Index(out, "SOCKET_RCVBUFF") > strings.Index(out, "NETFILTER_DROP") {
		t.Error("signals and rows must be sorted by count")
	}
}

func TestDropReasonsOldBpftraceRetry(t *testing.T) {
	sr := &seqRunner{res: []CmdResult{
		{ExitCode: 1, Stderr: "definitions.h:14:24: error: field has incomplete type 'enum skb_drop_reason'\n"},
		{Stdout: "@drop[3, __udp4_lib_rcv, 2048]: 500\n"},
	}}
	out := runDropReasons(t, dropEnv(t, sr, kfreeSkbFormat68), `{"duration":5}`)
	if len(sr.calls) != 2 || !strings.HasPrefix(sr.calls[1].Args[1], "enum skb_drop_reason {") {
		t.Fatalf("want a retry with the enum declared, calls: %v", sr.calls)
	}
	wantAll(t, out,
		"retried with an enum declaration",
		"[info] NO_SOCKET 100.0/s in __udp4_lib_rcv(500): no socket for the destination port",
	)
}

func TestDropReasonsOldKernel(t *testing.T) {
	sr := &seqRunner{res: []CmdResult{{Stdout: "@drop[0, tcp_v4_rcv, 2048]: 70\n@drop[0, nf_hook_slow, 2048]: 30\n"}}}
	out := runDropReasons(t, dropEnv(t, sr, kfreeSkbFormatOld), `{"duration":10}`)
	if s := strings.Join(sr.calls[0].Args, " "); strings.Contains(s, "args->reason") {
		t.Errorf("old kernel has no reason field: %s", s)
	}
	wantAll(t, out, "does not record drop reasons", "[info] tcp_v4_rcv: 70 drops (7.0/s).", "## Drops by kernel function")
	if strings.Contains(out, "## Drops by reason") {
		t.Error("no reason table without reasons")
	}
}

func TestDropReasonsQuietAndBenign(t *testing.T) {
	sr := &seqRunner{res: []CmdResult{{Stdout: "Attaching 2 probes...\n"}}}
	out := runDropReasons(t, dropEnv(t, sr, kfreeSkbFormat68), `{"duration":5}`)
	wantAll(t, out, "[ok] no packet was dropped during the 5s window")

	sr = &seqRunner{res: []CmdResult{{Stdout: "@drop[3, __udp4_lib_rcv, 2048]: 12\n"}}}
	out = runDropReasons(t, dropEnv(t, sr, kfreeSkbFormat68), `{"duration":5}`)
	wantAll(t, out, "[ok] only low rates of normally harmless drops")
}

func TestParseDropReasons(t *testing.T) {
	m := parseDropReasons(kfreeSkbFormat68)
	if m[6] != "SOCKET_RCVBUFF" || m[77] != "NEIGH_FAILED" || len(m) != 8 {
		t.Errorf("got %v", m)
	}
}
