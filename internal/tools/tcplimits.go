package tools

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// A connection counts as limited by a buffer when it was sending for at
// least limitMinBusyPct % of the window and at least limitMinPct % of that
// sending time was spent limited by the peer's receive window or by its own
// send buffer. Buffer maxima below smallBufMax make every connection slow on
// any real RTT (the kernel defaults are 6 MB for tcp_rmem and 4 MB for
// tcp_wmem).
const (
	limitMinBusyPct = 20
	limitMinPct     = 10
	smallBufMax     = 256 << 10
)

// ssSnapshot runs ss -tinmp and parses the established connections; ok is
// false when ss is missing or fails.
func ssSnapshot(ctx context.Context, e *Env) ([]ssConn, bool) {
	res, err := e.Runner.Run(ctx, Command{Names: []string{"ss"}, Args: []string{"-tinmp"}, Timeout: 10 * time.Second})
	if err != nil || res.ExitCode != 0 {
		return nil, false
	}
	return parseSSInfo(res.Stdout), true
}

type limitHit struct {
	c                        ssConn
	busyPct, rwndPct, sndPct float64
	rcvFull, sndFull         bool
}

// bufferLimited compares two ss snapshots taken secs apart. busy,
// rwnd_limited and sndbuf_limited are cumulative timers, so only their growth
// in the window tells what limits a connection now; a full receive or send
// buffer at the end is checked directly.
func bufferLimited(before, after []ssConn, secs float64) []limitHit {
	prev := map[string]ssConn{}
	for _, c := range before {
		prev[c.local+"|"+c.peer] = c
	}
	var hits []limitHit
	for _, c := range after {
		p, ok := prev[c.local+"|"+c.peer]
		h := limitHit{c: c, rcvFull: c.rcvbufFull(), sndFull: c.sndbufFull()}
		if ok && secs > 0 {
			busy := c.busyMs - p.busyMs
			h.busyPct = busy / (secs * 10)
			if busy > 0 {
				h.rwndPct = (c.rwndMs - p.rwndMs) * 100 / busy
				h.sndPct = (c.sndbufMs - p.sndbufMs) * 100 / busy
			}
		}
		sending := h.busyPct >= limitMinBusyPct
		if (sending && (h.rwndPct >= limitMinPct || h.sndPct >= limitMinPct)) || h.rcvFull || h.sndFull {
			hits = append(hits, h)
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		return max(hits[i].rwndPct, hits[i].sndPct) > max(hits[j].rwndPct, hits[j].sndPct)
	})
	return hits
}

// smallBufferSignals flags settings that cap the window, and so the
// throughput, of every connection: window scaling off (64 KB at most),
// receive autotuning off, and tcp_rmem / tcp_wmem maxima far below the
// kernel defaults.
func smallBufferSignals(procRoot string) []string {
	var out []string
	if ws := readSysctlVals(procRoot, "net/ipv4/tcp_window_scaling"); ws.ok && ws.vals[0] == 0 {
		const win = 64 << 10
		out = append(out, fmt.Sprintf("[warn] net.ipv4.tcp_window_scaling is 0: new connections cannot negotiate window scaling, so their windows stop at 64 KB whatever tcp_rmem/tcp_wmem allow; one connection moves at most %s at 10 ms RTT and %s at 50 ms. Set it back to 1 (connections opened while it was 0 keep the limit)",
			humanMbps(ceilingMbps(win, 10*time.Millisecond)), humanMbps(ceilingMbps(win, 50*time.Millisecond))))
	}
	if mod := readSysctlVals(procRoot, "net/ipv4/tcp_moderate_rcvbuf"); mod.ok && mod.vals[0] == 0 {
		def := "tcp_rmem default"
		if r := readSysctlVals(procRoot, "net/ipv4/tcp_rmem"); r.ok && len(r.vals) >= 2 {
			def = fmt.Sprintf("the tcp_rmem default %s", humanBytes(r.vals[1]))
		}
		out = append(out, fmt.Sprintf("[warn] net.ipv4.tcp_moderate_rcvbuf is 0: receive-buffer autotuning is off, so receive buffers stay at %s instead of growing toward tcp_rmem max with the bandwidth-delay product", def))
	}
	adv := readSysctlVals(procRoot, "net/ipv4/tcp_adv_win_scale")
	advScale := int64(1)
	if adv.ok {
		advScale = adv.vals[0]
	}
	for _, s := range []struct {
		name, what string
		def        int64
	}{
		{"tcp_rmem", "receive", 6 << 20},
		{"tcp_wmem", "send", 4 << 20},
	} {
		v := readSysctlVals(procRoot, "net/ipv4/"+s.name)
		if !v.ok || len(v.vals) < 3 || v.vals[2] <= 0 || v.vals[2] >= smallBufMax {
			continue
		}
		win := v.vals[2]
		if s.name == "tcp_rmem" {
			win = effectiveWindow(win, advScale, true)
		}
		out = append(out, fmt.Sprintf("[warn] net.ipv4.%s max is only %s (kernel default %s): every TCP connection's %s window stays below %s, so one connection moves at most %s at 10 ms RTT and %s at 50 ms, however idle the link; tcp_tuning shows the ceiling per RTT",
			s.name, humanBytes(v.vals[2]), humanBytes(s.def), s.what, humanBytes(win),
			humanMbps(ceilingMbps(win, 10*time.Millisecond)), humanMbps(ceilingMbps(win, 50*time.Millisecond))))
	}
	return out
}

// tcpLimitAnalysis renders the buffer-limited connections and the small
// buffer settings for tcp_stats.
func tcpLimitAnalysis(procRoot string, before, after []ssConn, secs float64, ssOK bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n# TCP connections limited by a buffer now (ss -tinmp growth over %.0fs: busy, rwnd_limited, sndbuf_limited)\n", secs)
	for _, s := range smallBufferSignals(procRoot) {
		b.WriteString(s + "\n")
	}
	if !ssOK {
		b.WriteString("ss -tinmp unavailable\n")
		return b.String()
	}
	hits := bufferLimited(before, after, secs)
	if len(hits) == 0 {
		b.WriteString("none\n")
		return b.String()
	}
	for i, h := range hits {
		if i == 10 {
			fmt.Fprintf(&b, "... %d more\n", len(hits)-10)
			break
		}
		var why []string
		if h.rwndPct >= limitMinPct {
			why = append(why, fmt.Sprintf("the PEER's receive window %.0f%% of it (rwnd_limited)", h.rwndPct))
		}
		if h.sndPct >= limitMinPct {
			why = append(why, fmt.Sprintf("our send buffer %.0f%% of it (sndbuf_limited)", h.sndPct))
		}
		if h.sndFull {
			why = append(why, fmt.Sprintf("send buffer full (%s) and smaller than cwnd", humanBytes(h.c.sndbuf)))
		}
		if h.rcvFull {
			why = append(why, fmt.Sprintf("receive buffer full of unread data (%s of %s): this host reads slowly", humanBytes(h.c.rqueued), humanBytes(h.c.rcvbuf)))
		}
		if !h.c.wscale && (h.rwndPct >= limitMinPct || h.sndPct >= limitMinPct) {
			why = append(why, "no window scaling negotiated (no wscale in ss): the window cannot exceed 64 KB")
		}
		proc := h.c.proc
		if proc == "" {
			proc = "?"
		}
		fmt.Fprintf(&b, "%s %s -> %s: sending %.0f%% of the window, limited by %s; RTT %.1f ms\n",
			proc, h.c.local, h.c.peer, h.busyPct, strings.Join(why, "; "), h.c.rttMs)
	}
	b.WriteString("  [warn] these connections move only window/RTT bytes per second whatever the link speed: a small tcp_rmem/tcp_wmem or SO_RCVBUF/SO_SNDBUF, a slow reader, or a long RTT (including netem delay) caps their throughput without drops or retransmits; run tcp_tuning for the settings and ceilings\n")
	return b.String()
}
