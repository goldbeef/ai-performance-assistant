# perfdiag — AI performance diagnosis assistant (eBPF + LLM)

Describe a symptom, for example "this service's P99 is jittery". An LLM agent (Claude, or OpenAI and compatible APIs) picks and runs read-only diagnostic tools on the host (sysstat / procps / bcc / bpftrace), follows up on what they show, and finally writes a Markdown diagnosis report.

What is here: a CLI, 23 built-in safe diagnostic tools, timeouts and output truncation, Markdown reports, a monitoring mode that diagnoses intermittent problems automatically, and a fault-injection eval suite.

## Contents

- [Getting started](#getting-started)
  - [1. Build](#1-build)
  - [2. Copy to the Linux host](#2-copy-to-the-linux-host)
  - [3. Install dependencies, configure a model, run](#3-install-dependencies-configure-a-model-run)
  - [Not sure how to describe the problem: health-check mode](#not-sure-how-to-describe-the-problem-health-check-mode)
  - [Asking follow-up questions: interactive mode](#asking-follow-up-questions-interactive-mode)
  - [Intermittent problems: monitoring mode (`perfdiag watch`)](#intermittent-problems-monitoring-mode-perfdiag-watch)
  - [Debugging a single tool](#debugging-a-single-tool)
  - [Running a fault scenario by hand (two terminals)](#running-a-fault-scenario-by-hand-two-terminals)
  - [No Linux VM: run it in Docker on a Mac](#no-linux-vm-run-it-in-docker-on-a-mac)
- [How it works](#how-it-works)
  - [The agent loop](#the-agent-loop)
  - [Using OpenAI-compatible APIs](#using-openai-compatible-apis)
- [Built-in tools](#built-in-tools)
  - [How tools are chosen](#how-tools-are-chosen)
  - [Page cache analysis (`free_memory`)](#page-cache-analysis-free_memory)
  - [Direct reclaim analysis (`free_memory` + `direct_reclaim`)](#direct-reclaim-analysis-free_memory--direct_reclaim)
  - [Packet drop analysis (`net_drops`)](#packet-drop-analysis-net_drops)
  - [Interrupt concentration and CPU throttling (`cpu_irq`)](#interrupt-concentration-and-cpu-throttling-cpu_irq)
  - [RTT and retransmits per peer (`tcp_conn`)](#rtt-and-retransmits-per-peer-tcp_conn)
  - [Drop reason tracing (`drop_reasons`)](#drop-reason-tracing-drop_reasons)
  - [TCP connection states (`tcp_stats`)](#tcp-connection-states-tcp_stats)
  - [TCP buffer and window settings (`tcp_tuning`)](#tcp-buffer-and-window-settings-tcp_tuning)
  - [bcc on newer kernels](#bcc-on-newer-kernels)
  - [Security model](#security-model)
- [Eval: fault-injection scenarios](#eval-fault-injection-scenarios)
  - [Measured results](#measured-results)
- [Development](#development)
- [Roadmap](#roadmap)

## Getting started

eBPF only runs on Linux. The workflow is: build on a Mac (or any machine with Go), copy the binary to a Linux host, run it there.

### 1. Build

```bash
cd ai-performance-assistant
make test                       # optional: run the unit tests
make linux                      # builds bin/perfdiag-linux-amd64 and bin/perfdiag-linux-arm64
```

### 2. Copy to the Linux host

```bash
# Check the architecture with uname -m on the target first: x86_64 → amd64, aarch64 → arm64
scp bin/perfdiag-linux-amd64 <user>@<host>:~/

# VirtualBox VMs usually forward SSH, e.g. host port 1022 → guest port 22:
scp -P 1022 bin/perfdiag-linux-amd64 <user>@127.0.0.1:~/
ssh -p 1022 <user>@127.0.0.1
```

### 3. Install dependencies, configure a model, run

```bash
# Dependencies (Ubuntu/Debian)
sudo apt install -y procps sysstat iproute2 bpfcc-tools bpftrace
mv perfdiag-linux-amd64 perfdiag && chmod +x perfdiag

# Model backend (pick one). Put it in ~/.bashrc; never paste keys into chats or commit them
export OPENAI_API_KEY=sk-proj-...   # OpenAI; when only this is set, the openai backend is used
ant auth login                      # Claude; or export ANTHROPIC_API_KEY=...

# Diagnose. eBPF tools and dmesg need root; sudo -E keeps the API key and other env vars
sudo -E ./perfdiag "API service P99 went from 20ms to 500ms"

# Suspect process, extra context, print the model's thinking, report path
sudo -E ./perfdiag -pid 1234 -context "deployed a new release yesterday" -v -o report.md "API calls time out now and then"

# The symptom can also come from stdin
echo "disk writes are slow" | sudo -E ./perfdiag -

# Without root: classic tools only, no eBPF
./perfdiag -no-bpf "the machine feels sluggish"

# Control cost: a cheaper model, fewer turns, shorter sampling windows
sudo -E ./perfdiag -model gpt-5.1 -max-turns 8 -max-duration 5 "CPU is high"
```

By default the report goes to `perfdiag-report-<time>.md` in the current directory, and the conclusion is also printed to the terminal. The report is written in the language of your symptom description.

### Not sure how to describe the problem: health-check mode

The symptom does not have to be precise. Whatever it says, the model first runs a full triage; the description only points it at where to look first. Vague descriptions work:

```bash
sudo -E ./perfdiag "the machine feels a bit slow, check everything"
sudo -E ./perfdiag -pid 1234 "this process has been behaving oddly"
sudo -E ./perfdiag "monitoring shows a load alert"
sudo -E ./perfdiag -context "started after the 3pm release" "the API is slow at times"
```

Questions worth answering in the description, as many as you know: who notices the slowness (user reports, alerts, laggy ssh)? Which metric is off (P99, timeouts, load, CPU)? Which process is involved (pass `-pid`)? When did it start and what changed (pass `-context`)? Is it constant or intermittent?

**If you cannot say anything at all, leave the description out and get a health check:**

```bash
sudo -E ./perfdiag                    # host-wide health check
sudo -E ./perfdiag diagnose -pid 1234 # host-wide health check, with a close look at process 1234 and its cgroup
```

The health check walks through CPU, memory, disk, network, cgroup limits and the kernel log with the USE method and only drills down with eBPF when it finds a suspicious signal. The report is titled "Performance Health Check Report" and has these sections:

- **Health**: a one-line verdict (healthy / at risk / has problems) and why.
- **Findings**: graded [critical] / [warning] / [note], each with evidence numbers and likely impact.
- **Resource overview**: a table of utilisation, saturation, errors and verdict per resource.
- **Recommendations**: in priority order.
- **Not covered**: what this run could not check, e.g. failed tools, missing permissions, sampling windows too short.

### Asking follow-up questions: interactive mode

With `-i`, perfdiag does not exit after the report. It shows a `follow-up>` prompt and you keep asking in the **same conversation**:

```bash
sudo -E ./perfdiag -i -pid 7273 "The Python service has very high request latency, but low CPU usage"
...(diagnosis and report)...

follow-up> What are the threads holding the lock doing?
── follow-up 1 turn 1/6: thinking…
   ▶ offcpu_profile {"duration":10,"pid":7273}
...(answer)

follow-up> Would a bigger thread pool fix it?
...(answered from the existing evidence, not necessarily with new tool calls)

follow-up>            ← Enter, exit or Ctrl-D quits
```

- **The model remembers all earlier evidence**: for each follow-up it decides whether to answer from existing data or re-sample. It is told how long ago the diagnosis started, as a reminder that old data may be stale and that questions about "now" need fresh samples.
- **Each follow-up has its own turn budget**: set by `-follow-up-turns`, default 6; as in the diagnosis, the last turn forbids tool calls and forces an answer. `-timeout` applies to the diagnosis and to each follow-up separately.
- **Ctrl-C interrupts only the current step**: during a diagnosis or a follow-up, Ctrl-C stops just that step; the collected evidence is kept and you can keep asking. Ctrl-C at the `follow-up>` prompt exits.
- **A failed diagnosis can be resumed**: if the initial diagnosis did not finish its report (network failure, timeout, Ctrl-C), `-i` drops into follow-up mode instead of exiting. Type "continue" and the model resumes from the evidence it already has and writes the full report, without starting over.
- **The report is updated live**: the report file is rewritten after every follow-up. Follow-ups are appended as "Follow-up 1: …", "Follow-up 2: …" sections; the tool-call appendix gains a "Phase" column showing whether each call belongs to the diagnosis or to a follow-up.
- **Mind the cost**: each follow-up sends the full conversation history (including every earlier tool output) to the model again, so each follow-up costs more than the last. The Claude backend uses prompt caching, which makes the repeated part cheap; OpenAI also caches long prefixes automatically.

Good follow-up questions:

| Kind | Examples |
| --- | --- |
| Dig into a conclusion | "Which lock is the futex wait on?" "Where does this process spend its off-CPU time?" |
| Verify a fix | "I raised cpu.max to 2 CPUs. Is it still throttled?" |
| Rule out a hypothesis | "Could it be the disk?" "Can we rule out the network?" |
| Explain the report | "What does nr_throttled mean?" "How do I read this histogram?" |
| Get concrete commands | "How do I keep monitoring this metric?" |

### Intermittent problems: monitoring mode (`perfdiag watch`)

When a problem shows up only once in a long while ("it hangs for a moment every few tens of minutes"), a single diagnosis samples at most 120 seconds and will miss it. `watch` reads counters every second in the background, starts a diagnosis automatically when a rule fires, and hands the model the per-second timeline from before the trigger:

```bash
# Monitor indefinitely and diagnose on anomalies; by default at most 3 diagnoses with a 10-minute cooldown
sudo -E ./perfdiag watch "API calls time out now and then" -dir /var/tmp/perfdiag

# Record events and their timelines only, no model calls (free, unlimited by default; good for an overnight run)
sudo ./perfdiag watch -no-diagnose -dir /var/tmp/perfdiag

# List and adjust rules: name=threshold, name=threshold:sustain_seconds, name=off
./perfdiag watch -list-rules
sudo -E ./perfdiag watch -rule mem_pressure=25:5 -rule cpu_saturated=off
```

**Sampled metrics**: all read from `/proc` and `/sys` once a second; the overhead is negligible.

| Category | Metrics |
| --- | --- |
| CPU | utilisation, iowait, steal, PSI cpu, busiest single CPU's interrupt time |
| Memory | PSI memory (some/full), MemAvailable, direct reclaim (allocstall, pgscan_direct), refaults, OOM kills |
| Disk | PSI io, the highest await and utilisation across disks |
| Network | the same drop categories as the `net_drops` timeline (NIC, softnet, UDP, listen queue, TCP memory, conntrack), TCP retransmission rate |

**Default rules**: thresholds are conservative; each one corresponds to something users would feel.

| Rule | Condition |
| --- | --- |
| `cpu_pressure` / `cpu_saturated` / `cpu_steal` | PSI cpu ≥ 50% for 5 s / utilisation ≥ 95% for 30 s / steal ≥ 10% for 10 s |
| `cpu_irq_hot` | any single CPU spends ≥ 50% of its time in hardirq + softirq, for 5 s |
| `mem_pressure` / `low_memory` | PSI memory ≥ 10% for 2 s / MemAvailable ≤ 5% for 5 s |
| `direct_reclaim` / `oom_kill` | fire on the first occurrence |
| `io_pressure` / `disk_latency` | PSI io ≥ 50% for 5 s / await ≥ 100 ms for 3 s |
| `drop_*` | NIC drops ≥ 10/s; every other drop category fires on any drop |
| `tcp_retrans` | retransmission rate ≥ 5% for 3 s (not computed below 100 segments sent per second) |

**After a trigger**:

- Each rule fires once per episode and re-arms only after the anomaly clears.
- While a diagnosis is running or during the cooldown (`-cooldown`, default 10 minutes), new events are printed but not diagnosed. After `-max-diagnoses` (default 3) watch exits, which caps model cost.
- The diagnosis prompt names the rule and the value that fired, and the context includes the per-second timeline for the 60 seconds before the trigger (`-before`). The prompt reminds the model that the anomaly may be over before the diagnosis starts, that normal current samples do not mean there is no problem, that it should reason from the timeline and since-boot totals, and that it should say what to capture next time.
- Reports go to `perfdiag-watch-<time>-<rule>.md` under `-dir`, with the timeline before the trigger, the diagnosis, and the timeline after the trigger (sampling continues during the diagnosis, showing whether the anomaly cleared). With `-no-diagnose`, `perfdiag-event-*.md` files hold just the before/after timelines.
- On Ctrl-C or when `-duration` expires, watch waits for a running diagnosis to finish its report before exiting.

### Debugging a single tool

Run one tool directly, without the model, to check that it works on this host:

```bash
./perfdiag tools list                               # list every tool and its parameters
sudo ./perfdiag tools run runqlat '{"duration":5}'
sudo ./perfdiag tools run process_info '{"pid":1234}'
```

### Running a fault scenario by hand (two terminals)

Faults come from [linux-performance-lab](https://github.com/goldbeef/linux-performance-lab) (`sudo ./lab setup` once installs stress-ng, fio and the rest).

```bash
# Terminal 1: inject a fault for 300 seconds (lab list shows all 36)
sudo ./lab run cpu-saturation -d 300

# Terminal 2: diagnose
sudo -E ./perfdiag "the service has become slow" -o cpu.md
```

### No Linux VM: run it in Docker on a Mac

The full workflow works, but only bpftrace is usable for eBPF. bcc tools need kernel headers, which cannot be installed for Docker Desktop's linuxkit kernel.

```bash
make linux
docker run --rm -it --privileged --pid=host -e OPENAI_API_KEY \
  -v "$PWD/bin":/b ubuntu:24.04 bash

# inside the container:
apt-get update && apt-get install -y procps sysstat iproute2 bpftrace stress-ng
stress-ng --cpu 20 --timeout 300s &                  # optional: saturate the CPU
/b/perfdiag-linux-arm64 "API service P99 is high"    # arm64 on Apple silicon, amd64 on Intel Macs
```

Common flags (`perfdiag diagnose -h` lists them all):

| Flag | Default | Meaning |
| --- | --- | --- |
| `-pid` | — | suspected process |
| `-context` | — | extra context: service type, recent changes, numbers from dashboards |
| `-provider` | `auto` | `anthropic` / `openai`; auto: openai when only `OPENAI_API_KEY` is set, otherwise anthropic |
| `-model` | per backend | anthropic: `claude-opus-5-5`; openai: `$OPENAI_MODEL`, or `gpt-5.1` when unset (`gpt-5` was shut down on 2026-12-11; newer models such as gpt-5.4+ and gpt-6.x reject function tools together with reasoning on the Chat Completions API that perfdiag uses, unless `-effort none`) |
| `-base-url` | `$OPENAI_BASE_URL` | API base URL for the openai backend, for compatible APIs |
| `-effort` | per backend | anthropic: low…max, default high; openai: sent as `reasoning_effort`, not sent by default (non-reasoning models reject it) |
| `-max-turns` | 15 | model turn limit; the last turn is forced to write the report |
| `-max-duration` | 30 | maximum sampling window per tool (seconds) |
| `-max-long-duration` | 120 | maximum sampling window for counter-only tools (`net_drops`), for intermittent problems (seconds) |
| `-max-output` | 8000 | maximum bytes of one tool output sent back to the model |
| `-no-bpf` | false | classic tools only (no root / no BPF) |
| `-o` | `perfdiag-report-<time>.md` | report path; `-` writes to stdout |
| `-v` | false | print the model's thinking summaries |

## How it works

perfdiag is a tool-use AI agent. The code does not decide what to check or in which order: the LLM reads each tool's output and decides what to call next, until it has enough evidence to write the report. Its reach is fixed, though: it can only call the 22 read-only tools, with three bounded integer parameters.

| | A diagnostic script | perfdiag |
| --- | --- | --- |
| What happens next | hard-coded | the model decides after reading the previous output |
| Conclusions | a human reads the output | the model writes a report that cites the numbers |
| What it can do | whatever the script does | only tools from a fixed list, with validated input |

### The agent loop

The core is one loop, `Session.run` in `internal/agent/agent.go`:

```
┌──────────────── request 1 ────────────────┐
│ system: diagnosis method + report format  │
│ user:   symptom / PID / context / time    │
│ tools:  22 tool names, descriptions, JSON │
│         schemas of their parameters       │
└─────────────────────┬─────────────────────┘
                      ▼
               LLM returns a turn
                      │
        ┌─────────────┴──────────────┐
   has tool calls                text only
        │                            │
        ▼                            ▼
 perfdiag validates the input,   that is the report;
 runs the tools concurrently     the loop ends and the
 (4 at a time)                   Markdown file is written
        │
        ▼
 each output goes back as a tool_result,
 appended to the conversation ──► next request
```

**1. What each request carries.** The providers' native tool-use APIs are used; no text parsing.

- **System prompt** (`internal/agent/prompt.go`): triage with the "60-second checklist" first, apply the USE method (utilisation, saturation, errors) to every resource, then drill down with eBPF. It also explains how to read the metrics, requires every conclusion to cite numbers from tool output, asks to rank evidence by whether it is happening now, and defines the report sections.
- **User message**: the symptom, the PID, extra context, and the host's local time.
- **Tool definitions**: each tool's name, a description of when to use it, and a JSON Schema of its parameters. The descriptions are what the model picks tools by.

**2. How the model "calls" a tool.** The model never executes anything on the host. Its reply only says "call `mpstat` with `{"duration":5}`", possibly several calls at once. perfdiag does the rest:

- validates the input (`Registry.Execute` in `internal/tools/registry.go`): unknown fields, out-of-range values and non-existent PIDs are rejected;
- runs a fixed argv with `exec`, without a shell, under a timeout;
- truncates the output to 8 KB (head and tail kept) and returns it as a `tool_result`. Errors go back too, so the model can adjust: given `duration must be between 1 and 5`, it retries with 5 in the next turn.

**3. The whole history is resent every turn.** LLM APIs are stateless, so each request carries **every earlier message and tool output**. That is why more turns cost more (a diagnosis is about 50k tokens), and why follow-ups "remember" the earlier evidence: a follow-up is just another user message in the same conversation. The Claude backend enables prompt caching, so the repeated prefix is billed at a much lower rate; OpenAI caches long prefixes automatically.

**4. A report is always produced.**

- `-max-turns` limits the turns (default 15);
- on the second-to-last turn, a notice is appended to the tool results: the budget is nearly used up, write the report next;
- the last request sets `tool_choice: none`, so the model cannot call tools and has to write the report.

**5. Pluggable model backends.** The agent does not know which model is behind it; it depends only on two interfaces in `internal/llm/llm.go`:

```go
type Provider interface {
    Start(system, user string, tools []ToolSpec) Conversation
}
type Conversation interface {
    Next(ctx context.Context, final bool) (*Turn, error) // send the request, get text + tool calls back
    AddToolResults(results []ToolResult, note string)
    AddUserMessage(text string)                          // follow-ups
}
```

Each backend keeps the history in its own native format and converts between them, so the loop never changes:

- `anthropicllm`: Claude Messages API (official Go SDK) with adaptive thinking, effort, automatic prompt caching and server-side refusal fallback; `tool_use` / `tool_result` content blocks; thinking blocks are kept verbatim in the history.
- `openaillm`: Chat Completions + function calling over plain net/http, with automatic retries on 429/5xx; `tool_calls` and `role: tool` messages. Tool errors are sent back with an `ERROR:` prefix (this API has no is_error field). DeepSeek, Qwen, Ollama and other compatible APIs use this backend too.

**Example: the `softirq-hotspot` eval scenario**

| Turn | The model's decision | What perfdiag does |
| --- | --- | --- |
| 1 | triage: asks for 11 tools at once, including `mpstat`, `net_drops`, `tcp_conn` | runs them concurrently and returns the outputs |
| 2 | sees CPU0 at 99% `%soft` and, following the prompt's rule, calls `cpu_irq` | returns: 69% of NET_RX on CPU0, lo `rps_cpus=1` |
| 3 | has enough evidence and calls no tool: writes the report | receives plain text, ends the loop, writes the Markdown file |

Run with `-v` to see the model's thinking summary for every turn in the terminal. The report appendix keeps each call's input, duration and raw output, so humans can check the model's conclusions.

### Using OpenAI-compatible APIs

```bash
# OpenAI
export OPENAI_API_KEY=sk-...
sudo -E ./perfdiag "API P99 is jittery" -model gpt-5.1 -effort medium

# DeepSeek / Qwen / local vLLM, Ollama and other compatible APIs
sudo -E ./perfdiag -provider openai -base-url https://api.deepseek.com/v1 -model deepseek-chat "disk writes are slow"
sudo -E ./perfdiag -provider openai -base-url http://localhost:11434/v1 -model qwen3 "memory keeps growing"
```

The model must support function calling (tool calls), ideally several calls per turn. Diagnosis quality depends heavily on the model's reasoning; small models tend to skip triage or make up numbers.

## Built-in tools

| Tool | Source | Parameters | Purpose |
| --- | --- | --- | --- |
| `system_overview` | uptime, uname, nproc, PSI, cgroup `cpu.stat`, `io.max`/`io.stat`, per-thread context switches + wchan, per-process `FDSize`/`limits`/`fd` (1 s) | — | load, kernel, CPU count, cpu/memory/io pressure, the cgroups being throttled by their CPU quota right now (cpu.max, processes in them), the cgroups with an IO limit (io.max) and their read/write rates against it (a warning when one runs at the limit or stalls on IO), processes whose threads queue on futexes while switching often (lock contention candidates, invisible in CPU and PSI), and processes at or near their open-file limit (RLIMIT_NOFILE) with fd growth and what the fds point to, plus host-wide file handles against fs.file-max |
| `kernel_log` | dmesg (root) | — | OOM, hung tasks, hardware and network errors |
| `vmstat` | procps | duration | run queue, memory, swap, IO, context switches |
| `mpstat` | sysstat | duration | per-CPU utilisation, %steal, %soft |
| `pidstat` | sysstat | pid?, duration | per-process/thread CPU, IO, voluntary/involuntary switches |
| `iostat` | sysstat | duration | per-disk IOPS, throughput, await, queue, %util |
| `free_memory` | free + /proc/meminfo + /proc/vmstat | duration | available memory plus page cache analysis: Active/Inactive(file) breakdown, what cannot be freed directly (Shmem, dirty, mapped), dirty throttle thresholds (a warning when vm.dirty_* is set far below the default), reclaim activity (refaults, kswapd and direct reclaim, major faults); kernel slab memory (share of RAM, growth, largest `/proc/slabinfo` caches, negative dentries) |
| `net_dev` | sar -n DEV | duration | NIC throughput |
| `tcp_stats` | /proc/net/tcp{,6} + sar -n TCP,ETCP + ss -s + ss -tinmp at both ends of the window | duration | connection-state analysis (TIME_WAIT port exhaustion, CLOSE_WAIT leaks, SYN_SENT pile-ups), connection rates, retransmits; connections limited by a buffer during the window (sending time spent rwnd_limited or sndbuf_limited, full buffers) and settings that cap every connection's window (tcp_window_scaling or tcp_moderate_rcvbuf off, tcp_rmem/tcp_wmem maxima far below the defaults) |
| `net_drops` | /sys/class/net stats + ethtool -S/-g + tc -s qdisc + softnet_stat + /proc/net/snmp, netstat (the source of `netstat -s`) + conntrack stats + iptables-save -c / nft + /proc/net/stat/arp_cache, ndisc_cache, ip neigh | duration | locates drops and errors by layer: NIC ring overflow, physical errors, qdisc drops and shaping (incl. netem), kernel backlog, UDP buffer overflow, TCP retransmission rate, accept queue overflow, socket memory, conntrack table full, firewall-rule drops, failed neighbour (ARP/NDP) resolution with the INCOMPLETE/FAILED entries (the default gateway flagged); names the socket/process for UDP drops |
| `tcp_tuning` | /proc/sys/net + link speed + ss -tinmp | — | whether TCP buffer and window settings fit: per-connection throughput ceiling from the bandwidth-delay product; connections without window scaling; three buffer bottlenecks (peer receive window, local send buffer, local receive buffer), summarised per process |
| `tcp_conn` | ss -tinop (two samples) + ss -tln | pid?, duration, top_n | TCP health per peer: srtt distribution vs minrtt (baseline latency), jitter, in-window retransmission rate, DSACK spurious retransmits, connections in RTO backoff, owning processes |
| `cpu_irq` | /proc/interrupts, /proc/softirqs, /proc/stat (two samples) + /proc/irq/*/smp_affinity_list + NIC queues and rps_cpus + cpufreq, thermal | duration | whether interrupt and softirq work piles onto one CPU: per-CPU hardirq/softirq time, softirq rates by type (NET_RX, TIMER, BLOCK…) and CPU, the busiest hardware IRQs and their affinity, NIC queue count, RPS masks (incl. lo), irqbalance; CPU current vs max frequency, governor, frequency caps, thermal throttling counters |
| `cpu_counters` | perf stat (cycles, instructions, cache-references, cache-misses, task-clock) | pid?, duration | IPC and cache misses per 1000 instructions for a process or the host: whether slow code is stalled on memory (memory-bandwidth / last-level-cache contention). Says so plainly when the host has no hardware counters (many VMs) |
| `drop_reasons` | bpftrace (tracepoint `skb:kfree_skb`) | duration, top_n | counts every packet the kernel drops: by drop reason (5.17+, e.g. NETFILTER_DROP, SOCKET_RCVBUFF, NEIGH_FAILED), dropping kernel function and protocol, with an explanation of each reason; covers drop paths that have no counter |
| `process_info` | /proc + cgroup | pid | process state, limits, sched, fd count and what the fds point to (grouped by file path, socket, pipe), cgroup CPU throttling and memory limits |
| `runqlat` | bcc, falling back to bpftrace | pid?, duration | scheduler run-queue latency histogram |
| `biolatency` | bcc, falling back to bpftrace | duration | per-disk block IO latency histogram |
| `cpu_profile` | bcc profile (eBPF) | pid?, duration, top_n | on-CPU flame-graph data, aggregated into top processes/functions/stacks |
| `offcpu_profile` | bcc offcputime, falling back to bpftrace | pid?, duration, top_n | blocking stacks (locks, IO, sleep), ranked by blocked time |
| `tcp_retrans` | bcc tcpretrans -c (eBPF) | duration | retransmits per connection |
| `syscall_count` | bpftrace (eBPF) | pid?, duration | syscall counts by process or by syscall |
| `failed_lookups` | bpftrace (eBPF) on open/stat/access/exec syscalls | pid?, duration | which processes look up paths that do not exist (ENOENT) per second, with the last missing path and its directory: the source of negative dentries, file polling, long PATH or library searches |
| `direct_reclaim` | bpftrace (eBPF) | pid?, duration, top_n | which processes stall in memory reclaim and for how long: global direct reclaim, cgroup (memcg) reclaim, direct compaction, reclaim throttling |

### How tools are chosen

Nothing in the code hard-wires "in situation X call tool Y". Each turn, the model chooses tools from three things: the method in the system prompt (triage, then USE per resource, then eBPF drill-down), each tool's description, and the anomalies in the previous turn's output.

**Phase 1: triage.** Turn 1 usually runs the whole 60-second checklist (`system_overview`, `kernel_log`, `vmstat`, `mpstat`, `pidstat`, `iostat`, `free_memory`, `net_dev`, `tcp_stats`, `net_drops`) concurrently. The symptom shifts priorities, but the prompt forbids skipping triage entirely, because the reported symptom is often a downstream effect of a different resource.

**Phase 2: drill down on signals.**

| Signal seen in triage | Drill-down tool | Question it answers |
| --- | --- | --- |
| run queue r above the CPU count, high PSI cpu, P99 jitter | `runqlat` | how long threads wait for a CPU, and the shape of that distribution |
| high CPU utilisation, which code is it | `cpu_profile` | on-CPU hot spots: which process, function, stack |
| CPU not busy but requests still slow, threads waiting | `offcpu_profile` | where threads block: locks, IO, sleep, epoll |
| high disk await or queue depth, high iowait | `biolatency` | IO latency distribution, how much tail the average hides |
| calls to one service are slow or time out; which peer, how much network latency | `tcp_conn` | which peer has high RTT, distance or queueing, retransmits or stuck in RTO |
| retrans/s > 0 in `tcp_stats`, or a high retransmission rate in `net_drops` | `tcp_retrans` | which connections (addresses and ports) retransmit |
| one CPU with high %soft or %irq in mpstat while others idle; packet processing looks CPU-bound | `cpu_irq` | which softirq / device interrupt lands on that CPU; single-queue NIC, IRQ affinity or RPS mask |
| compute is clearly slower, but CPU, memory and IO are not saturated | `cpu_irq` | whether the CPU is throttled: governor, frequency cap, thermal throttling |
| a process does the same work more slowly, but is not waiting for CPU, throttled or blocked | `cpu_counters` | whether it is stalled on memory: low IPC with many cache misses points at memory-bandwidth or cache contention from neighbours |
| high %sys, many context switches | `syscall_count` | which process and which syscall is flooding |
| `free_memory` flags a large dentry slab or millions of negative dentries | `failed_lookups` | which process looks up which missing names, and in which directory |
| `free_memory` shows allocstall, pgscan_direct, compact_stall, high memory PSI, or growing high/max in a cgroup's `memory.events` | `direct_reclaim` | which processes stall in reclaim, how long each time, how long in total |
| `net_drops` cannot tell which layer drops (only IP discards, rx_dropped), or the user reports loss but no counter moves | `drop_reasons` | why the kernel drops the packet and in which function |
| low throughput: large transfers slow, cross-site copies lag, while CPU and drops are fine | `tcp_tuning` | whether buffer or window settings cap per-connection throughput |
| `-pid` given, or a container is suspected | `process_info` | process state, fd count, cgroup CPU throttling and memory limits |

**When it does not drill down:**

- **Triage already explains the problem**: e.g. pidstat shows one process using every CPU. The model stops early and explains in the report why it did not drill down.
- **Tools fail**: e.g. bcc is missing or there is no root. The model works with the evidence it has and lists the missing data in the report.
- **The turn budget runs out**: the last turn is forced to write the report without tool calls.

**How you can steer tool choice:**

| What you do | Effect |
| --- | --- |
| A specific symptom such as "disk writes are slow" | disk drill-down first |
| `-pid 1234` | pidstat, runqlat, cpu_profile etc. look only at that process, and `process_info` gets used |
| `-context "runs in K8s"` | more inclined to check cgroup throttling |
| `-no-bpf` | all eBPF tools disabled; triage only |
| a small `-max-turns` | fewer drill-down turns |

Which tools a diagnosis used is listed in the "Appendix: tool calls" at the end of the report. Run with `-v` to also see the model's per-turn thinking summaries in the terminal.

**Not covered yet**: memory-leak trends and file-system-level latency. For these the model can only infer indirectly.

### Page cache analysis (`free_memory`)

A large buff/cache in `free` does not mean memory is short: the kernel uses idle memory as page cache and reclaims it when needed. `free_memory` puts a computed analysis in front of the raw `/proc/meminfo` so the model can tell "cache is just occupying idle memory" from "cache is too small and thrashing":

| Part | Content | Used to judge |
| --- | --- | --- |
| Breakdown | size and share of Active(file) and Inactive(file), inactive:active ratio | how much is hot data; how much the inactive list can still give up cheaply |
| What cannot be freed directly | Shmem (tmpfs, shared memory), Dirty + Writeback, Mapped, Unevictable; dirty thresholds estimated from `vm.dirty_*` | how much `free`'s buff/cache overstates reclaimable memory; whether writes will be throttled |
| Reclaim activity | deltas of two `/proc/vmstat` reads over the window: workingset refaults, pgscan/pgsteal (kswapd and direct reclaim separately), reclaim efficiency, pgactivate/pgdeactivate, major faults | whether the cache is thrashing; whether threads stall in direct reclaim |
| Signals | automatic `[warn]` / `[info]`, e.g. cache thrashing (refaults ≥ 100 pages/s), direct reclaim, reclaim running with a tiny inactive list, a high Shmem share, dirty close to the throttling threshold | ready-made leads for the model, with the raw numbers kept for checking |

### Direct reclaim analysis (`free_memory` + `direct_reclaim`)

When free memory drops below a zone's low watermark, kswapd reclaims in the background; below the min watermark, the allocating thread has to reclaim (and, if needed, compact) **by itself** before it can continue. That wait is direct reclaim, and it shows up directly as application latency. The analysis has two layers:

**Layer 1: the "Direct reclaim analysis" in `free_memory`** (no root needed; runs during triage)

- Reclaim rates over the window: allocstall (tasks entering direct reclaim), pgscan/pgsteal_direct and efficiency, pgscan_direct_throttle, compact_stall/success/fail.
- **Since-boot totals**: none in the window but some since boot suggests an intermittent problem.
- Memory PSI (some/full avg10).
- Free pages vs min/low/high watermarks per zone. **Judged per node**: if one zone is below its watermark but other zones have free memory, allocations fall back to them, so this is only `[info]`, not a false alarm. On arm64 most memory sits in the DMA zone and the Normal zone is often below low, which is exactly this case.
- Signals: direct reclaim, low reclaim efficiency (without swap only file cache can be reclaimed, not anonymous memory), reclaim throttling, mostly failing direct compaction (fragmentation), high PSI full, a node below its min watermark.

**Note**: the kernel does not count reclaim caused by cgroup limits (memory.high/max) in `/proc/vmstat`. A container that reclaims constantly can therefore show `[ok]` in `free_memory`; check the cgroup's `memory.events` (high/max counts) and `memory.pressure` in `process_info` instead.

**Layer 2: the eBPF tool `direct_reclaim`**, to pin it on processes

- Attaches to `vmscan:mm_vmscan_direct_reclaim_*` (global direct reclaim), `vmscan:mm_vmscan_memcg_reclaim_*` (cgroup reclaim), `compaction:mm_compaction_try_to_compact_pages` (direct compaction) and `vmscan:mm_vmscan_throttled` (reclaim throttling).
- Output:
  - a reclaim latency histogram;
  - processes ranked by reclaim count, total time, mean and max time, pages reclaimed;
  - the distribution of allocation orders: above 0 means large contiguous allocations;
  - throttling reasons;
  - short-lived processes (a new pid per request or loop) merged by command name.
- It checks tracefs for the available tracepoints first and attaches only to those; anything missing on older kernels is noted in the output.

Measured: on a VM, a cgroup with `MemoryHigh=100M` repeatedly reading a 600 MB file. In 5 seconds it caught 28943 memcg reclaims across 17 `cat` processes, 4–16 µs each, 254 ms in total, matching the growth of the high count in the cgroup's `memory.events`. Meanwhile the host-level `free_memory` showed no pressure, which is exactly the note above.

Older kernels (before 5.9) have no `workingset_refault_file`; `workingset_refault` is used instead. Rows for counters that do not exist show "unavailable".

### Packet drop analysis (`net_drops`)

Packets can be dropped at any layer of the receive and transmit path, and each layer has different causes and fixes. `net_drops` snapshots before and after the sampling window, reports per-second rates and since-boot totals per layer, and puts its verdicts (`[warn]` / `[info]` / `[ok]`) at the top of the output so they survive truncation:

| Layer | Source | Counters | Typical causes |
| --- | --- | --- | --- |
| NIC | `/sys/class/net/*/statistics` | rx_missed/fifo/over_errors | ring full: the host cannot drain fast enough, or the ring is too small (current and max from `ethtool -g` included) |
| | | rx_crc/frame/length_errors, tx_carrier_errors | physical layer: cable, optics, port, duplex mismatch |
| | | rx_dropped, tx_dropped | dropped after handing to the kernel, or transmit queue full |
| Driver | `ethtool -S` (physical NICs only) | counters with drop/miss/err/no_buf etc. in their names, e.g. per-queue drops | driver ring or buffer exhaustion |
| qdisc (egress queueing) | `tc -s qdisc show` | dropped, overlimits, requeues, backlog per qdisc | tbf/htb shaping above the configured rate; AQM drops in fq_codel/cake mean a saturated link; full pfifo; **netem injecting loss/delay** (always flagged, with or without traffic, and its parameters printed) |
| Kernel backlog | `/proc/net/softnet_stat` | dropped, time_squeeze per CPU | one CPU's input queue full (netdev_max_backlog), softirq budget exhausted |
| Protocol stack | `/proc/net/snmp`, `/proc/net/netstat` | UDP RcvbufErrors/SndbufErrors/NoPorts; TCP retransmission rate (fast retransmits, RTO timeouts and SYN retransmits separately); ListenOverflows/ListenDrops; TCPBacklogDrop, RcvQDrop, RcvPruned; TCPAbortOnMemory | the application reads too slowly or its buffer is too small, accept is too slow, TCP memory is short |
| conntrack | `nf_conntrack_count / max`; `/proc/net/stat/nf_conntrack` (or `conntrack -S`) | usage (warn ≥ 90%); rates of drop, early_drop, insert_failed, invalid | drop/early_drop: table full, new flows dropped; insert_failed: concurrent insert races, common with parallel UDP DNS A/AAAA lookups (the Kubernetes 5-second DNS timeout); invalid: packets in an invalid state, dropped by `--ctstate INVALID -j DROP` rules |
| Firewall rules | `iptables-save -c`, `ip6tables-save -c`, `nft list ruleset` | packet counts of every DROP/REJECT rule and DROP policy, ranked by in-window rate | rules blocking legitimate traffic, e.g. a mistaken deny rule or a DROP default policy |

Also:

- When UDP drops are found, `ss -uanpm` runs automatically and lists the sockets with non-zero drops and their processes.
- **Intermittent drops**: the default 5-second window can easily miss them. Three things address this:
  - **Per-second timeline**: within the window, the drop counters in `/proc` and `/sys` are read every second (file reads only, cheap) and listed per category (NIC, backlog, UDP, listen queue, TCP receive memory, conntrack, IP discards, retransmits) with local timestamps, to match against application error logs; drops are classed as sustained (≥ 80% of seconds) or bursty (≤ 30%). Driver, qdisc and firewall counters need commands and are read only at the start and end.
  - **Long windows allowed**: `net_drops` only reads counters, so a long window just means waiting longer. It has its own limit (default 120 s, `-max-long-duration`), separate from `-max-duration`. The prompt asks for a 30–120 s window for "occasional" symptoms.
  - **No drops in the window is not "no problem"**: counters that are non-zero since boot but did not grow in the window are listed separately with the uptime, to estimate frequency; the prompt then asks for a longer re-run, or for the report to say "intermittent, not observed this time" instead of ruling out the network.
- Firewall counters need root; this is noted when missing. iptables-nft rules appear in both `iptables-save` and `nft` and are de-duplicated by table name. nft drop rules without a `counter` cannot be measured; only their number is reported.
- qdiscs are interpreted by type: mq/mqprio statistics are the sum of their children, so only the children are checked to avoid duplicate warnings; the default noqueue (veth, lo, …) is counted but not listed.
- Nothing except firewall counters needs root. A layer whose command is missing or not permitted is skipped with a note; the other layers still report.

Measured (VM, faults injected on loopback only):

| Scenario | `net_drops` verdict |
| --- | --- |
| Idle host | `[ok]`; read 46 e1000 driver counters, ring 256/4096 |
| UDP receiver reading too slowly (SO_RCVBUF 4K) | UDP receive buffer overflow, matching the socket's drops in `ss`, process identified |
| `listen(1)` without accept, clients keep connecting | accept queue overflow 294/s; retransmission rate shows 64% but is noted as almost all SYN retransmits, i.e. failed connects, not data loss |
| netem 3% loss | TCP retransmission rate 2.95% |
| tbf 1mbit on lo + UDP flood | tbf shaping drops 1809.8 pkt/s, with the configured rate |
| netem 5% loss + 20ms delay on lo | reports netem and its parameters "delay 20ms loss 5%", even without traffic |
| iptables DROP rule + UDP flood | firewall drops 1855.5 pkt/s, with the exact rule |
| `nf_conntrack_max=256` + many new UDP flows | conntrack table 100% full, drop count growing |

### Interrupt concentration and CPU throttling (`cpu_irq`)

`mpstat` can show one CPU with a high `%soft`, but not which interrupts land there or why. `cpu_irq` reads `/proc/interrupts`, `/proc/softirqs` and `/proc/stat` twice, `duration` seconds apart; file reads only, no eBPF.

- **[warn] one CPU swamped by interrupts**: a CPU spends over 50% of its time in hardirq or softirq; lists the main softirq types on it.
- **[warn] a softirq type concentrated**: NET_RX, NET_TX or BLOCK above 1000/s with ≥ 70% on one CPU (≥ 50% when that CPU is already swamped). NET_RX comes with likely causes: a NIC with a single receive queue and RPS off, a multi-queue NIC whose IRQs all have the same affinity, an RPS mask selecting a single CPU (including on lo), irqbalance not running. NICs with few interrupts are not blamed.
- **Hardware interrupts**: the busiest IRQs, their distribution across CPUs and `smp_affinity_list`. Timer and inter-processor interrupts (IPIs) are per-CPU by nature and are ignored.
- **CPU frequency**: per-CPU current, max and capped frequency and governor; signals for busy CPUs running below 70% of max, a lowered `scaling_max_freq`, the powersave governor, thermal throttling counters, and temperatures above 90°C. VMs usually have no cpufreq; the tool then says to check on the host instead of reporting all clear.

`watch` has a matching rule, `cpu_irq_hot`: any CPU spending ≥ 50% of its time on interrupts for 5 s. The host-wide average hides this: one saturated CPU on a 4-CPU host averages out to 25%.

Measured (arm64 VM, lo's `rps_cpus` set to 1, 4 pairs of local UDP senders and receivers):

| Scenario | Result |
| --- | --- |
| No fault | no warnings, one info: enp0s8 has a single receive queue and RPS off |
| lo RPS on CPU0 + UDP flood | CPU0 softirq 99%; NET_RX 74k/s, 69% on CPU0; cause pinned on lo's rps_cpus=1, without wrongly blaming enp0s8 |
| `watch -no-diagnose` | `cpu_irq_hot` fired within 1 s of the load starting (99%) |
| CPU frequency | no cpufreq in the VM, explained as expected; throttling detection is covered by unit tests on fake data |
| LLM end to end (eval scenario `softirq-hotspot`) | first run 0/1: the model concluded from CPU0 `%soft` 99% without calling `cpu_irq` and recommended "enabling RPS on lo" (it was already enabled, with a one-CPU mask). After adding "when one CPU's %soft is high, confirm with `cpu_irq`; base RPS/affinity advice on the actual configuration" to the prompt: 2/2 passed, judge score 10 both times; both called `cpu_irq` in turn 2, named lo's rps_cpus=1 and recommended widening the mask; 3 turns, ~50k tokens |

### RTT and retransmits per peer (`tcp_conn`)

Previously network latency could not be measured; the model could only infer it from a netem configuration. `tcp_conn` samples `ss -tinop` twice, `duration` seconds apart, matches connections by 4-tuple and summarises per peer. Outbound connections are grouped by "address:port", inbound ones by "address -> local listening port". No eBPF needed.

- **RTT**: only connections active in the window count; an idle connection's srtt is old. srtt is compared with minrtt (the lowest RTT the connection has seen, i.e. the path's baseline):
  - both close and high: distance, which is normal;
  - srtt far above minrtt: queueing (congestion, bufferbloat) or a slow-ACKing peer. With small request/response traffic delayed ACKs also inflate srtt, so this is only a hint;
  - loopback RTT ≥ 1 ms is always flagged, and srtt vs minrtt tells fixed delay (netem) from queueing (tbf/htb shaping).
- **Retransmits**: in-window deltas only, not since-boot totals. Retransmission rate per peer, warning at ≥ 1%; DSACKs show how many were spurious (the original arrived); a high share points at reordering rather than loss.
- **RTO**: connections currently backing off in the retransmission timer (`backoff`, `timer:(on,…)`), usually an unresponsive or black-holed peer.
- A loopback connection appears once at each end; only the client side is kept. `pid` restricts the output to one process's connections.

Measured (VM, 5-second samples):

| Scenario | Verdict |
| --- | --- |
| Baseline (ssh only) | `[ok]` |
| netem 20ms + 3% loss on lo, bulk transfer | retransmits 3.6% (21/582), loopback RTT 41.8 ms flagged, process identified |
| Peer black-holed with iptables after the connection was established | 1 connection in RTO (backoff 5, rto 6.4 s) |
| tbf 50mbit on lo, bulk transfer | loopback RTT 41.8 ms with minrtt 0.04 ms: queueing, not fixed delay |
| 30ms added only to packets for port 19100 (prio + u32 + netem) | RTT 30.9 ms for 19100 vs 0.10 ms for 19200: the slow service is obvious at a glance |

### Drop reason tracing (`drop_reasons`)

`net_drops` relies on counters, and some drop paths have none: ARP resolution failures, rp_filter, or nothing more specific than IP discards. `drop_reasons` attaches bpftrace to the `skb:kfree_skb` tracepoint: every packet the kernel frees as a drop is counted.

- **Aggregation**: drop reason (`skb_drop_reason`, kernel 5.17+) × dropping kernel function × protocol, aggregated in the kernel, so the overhead is small.
- **Reason names**: read from the tracepoint's tracefs format file, so reasons added in newer kernels still get names. About 90 reasons come with explanations, and those that are normal in small numbers (NO_SOCKET, OTHERHOST, TCP_OLD_DATA, …) are marked; they do not trigger warnings at low rates, so background noise does not mislead the model.
- **Compatibility**:
  - bpftrace 0.14 (Ubuntu 22.04) cannot parse the enum field in the tracepoint and fails with "incomplete type". On that error the tool declares the enum in front of the script and retries. Newer bpftrace never needs the retry.
  - Kernels before 5.17 have no reason field; drops are counted per kernel function only, and the report says so.

Measured (VM, kernel 6.8, 5 s per scenario):

| Scenario | `drop_reasons` verdict |
| --- | --- |
| Idle baseline | `[ok]`, only 2 NOT_SPECIFIED on unix sockets |
| UDP receive buffer overflow | SOCKET_RCVBUFF 2366/s at `__udp_queue_rcv_skb` |
| iptables DROP + lots of UDP to closed ports | NETFILTER_DROP 19/s (`nft_do_chain`) flagged; NO_SOCKET 980/s marked "usually harmless, but the rate is high" |
| UDP to a non-existent address on the local subnet (ARP fails) | NEIGH_FAILED 44/s + NEIGH_QUEUEFULL 26/s. For comparison, `net_drops` showed `[ok]` at the same time: the counters see nothing |

### TCP connection states (`tcp_stats`)

`tcp_stats` reads `/proc/net/tcp` and `tcp6` before and after the sar sampling window (no root needed, and independent of `ss` output formats), counts connections per state, and looks closely at two states:

**TIME_WAIT**: kept for 60 s by the side that closes first. Many of them are not a problem in themselves; it warns only when:

- **Ports run out**: as a client, TIME_WAIT is summed per destination and compared with the size of `ip_local_port_range`. Above 50% of the range for one destination it warns, because connect() will fail with "Cannot assign requested address". Advice takes `tcp_tw_reuse` into account, distinguishing 2 (loopback only, the default on newer kernels) from 1 (global).
- **`tcp_max_tw_buckets` is near**, or TCPTimeWaitOverflow grows: extra TIME_WAIT sockets are destroyed immediately.
- **Short-connection rate**: TcpExt.TW estimates how many connections per second go through TIME_WAIT; when high, connection pooling or keep-alive is suggested.
- As a server (closing first locally), it sums per local port.

**CLOSE_WAIT**: the peer closed and the local application never called close(); almost always an application bug:

- Summed per process and port by scanning `/proc/*/fd` (other users' processes need root).
- Two snapshots separate connections present for the whole window (stuck) from new ones (leaking), and flag connections with unread data in the receive queue.
- The warning suggests `process_info` to check fds against the limit and `offcpu_profile` to see where threads are stuck.

**Other states**: SYN_SENT pile-ups (unresponsive peers, destinations listed), too many SYN_RECV half-open connections, too many FIN_WAIT2, too many connections waiting for the peer to ACK a FIN.

Measured (VM, loopback):

| Scenario | Verdict |
| --- | --- |
| Server accepts and never closes; clients keep connecting and closing | `python3(pid …)` on :19095 has 193 CLOSE_WAIT, 97 present all window and 96 new in the window, all with unread data |
| `ip_local_port_range` cut to 1000 ports, constant short connections | TIME_WAIT to 127.0.0.1:19096 uses 71% of the range; also notes that `tcp_tw_reuse=2` applies on loopback, so connects did not actually fail (0 failures in 992 client connections), consistent with the warning |

### TCP buffer and window settings (`tcp_tuning`)

A single TCP connection's throughput ceiling is about "effective window ÷ RTT". To fill a link, the window must be at least the bandwidth-delay product (BDP = bandwidth × RTT). Whether settings are reasonable therefore depends on link speed and real RTTs, not on the values alone. What `tcp_tuning` checks:

| Check | How it is judged |
| --- | --- |
| `tcp_window_scaling` | 0 caps every window at 64 KB (52 Mbit/s per connection at 10 ms RTT): always a warning |
| `tcp_moderate_rcvbuf` | 0 stops receive buffers from growing; they stay at the `tcp_rmem` default |
| `tcp_rmem` / `tcp_wmem` | checks min ≤ default ≤ max; computes the per-connection ceiling at 1/10/50/100 ms RTT from max (minus the `tcp_adv_win_scale` overhead on receive). Warns, with the BDP and a suggested value, when the ceiling at the real connections' p90 RTT is below half the link speed |
| `net.core.rmem_max/wmem_max` | **only limit SO_RCVBUF/SO_SNDBUF set by applications with setsockopt, and UDP**, not TCP autotuning (that is the max of `tcp_rmem`/`tcp_wmem`). An info when smaller than `tcp_rmem` max: an application setting its own buffer turns autotuning off and gets a smaller window; a warning when UDP buffer drops are present |
| `net.core.rmem_default/wmem_default` | default buffers for non-TCP (UDP) sockets, listed for reference |
| `tcp_mem` | compared with TCP's actual memory in `/proc/net/sockstat`; above the pressure threshold the kernel shrinks every connection's buffers |
| Other | warns when `tcp_sack` or `tcp_timestamps` is off; lists the congestion control algorithm and `tcp_slow_start_after_idle` |

**Evidence from live connections** (`ss -tinmp`, i.e. `ss -itmnp`):

First, **connections without window scaling**: when the peer or a middlebox (NAT, firewall, load balancer) does not support it, the window is 64 KB however large `tcp_rmem` is. The ceiling is computed from each connection's own RTT; it warns only when that is below the link speed, otherwise it is an info.

Then, **which buffer limits each connection**, distinguishing three bottlenecks, summarised per process:

| # | Bottleneck | Local role | Evidence | What to tune |
| --- | --- | --- | --- | --- |
| 1 | peer's receive window too small | sender | `rwnd_limited` ≥ 10% of send time (`busy`) | the receiver: its `tcp_rmem` max or SO_RCVBUF, window scaling, or a slow-reading receiver application |
| 2 | local send buffer too small | sender | the kernel's `sndbuf_limited` ≥ 10%, **or** skmem shows a full send buffer (w ≥ 90% of tb) smaller than the congestion window (tb < cwnd × mss) | local `tcp_wmem` max; a buffer stuck at a small size usually means the application set SO_SNDBUF (capped by `net.core.wmem_max`) |
| 3 | local receive buffer full | receiver | Recv-Q > 0 and skmem r ≥ 75% of rb | see the three causes by rb below |

Details:

- **Why #2 does not rely on kernel timing alone**: testing showed that when an application sets a small SO_SNDBUF, the kernel does not count sndbuf_limited and marks app_limited instead, hence the skmem check.
- **Why #3 uses 75%**: only part of the buffer is advertised as window; the rest is overhead. In testing, with a small application SO_RCVBUF, the sender was already stalled with r at 81% of rb. rwnd_limited is only recorded on the sender, so on the receiving host skmem is all there is. Causes by where rb sits:
  - rb below the `tcp_rmem` default: the application set SO_RCVBUF, fixing the size and turning autotuning off (capped at 2 × `net.core.rmem_max`);
  - rb already grown to `tcp_rmem` max: the application reads slower than data arrives, or max is below the BDP;
  - in between: autotuning is still on but the application reads slowly, and autotuning only grows the buffer as fast as the application reads.

**Limitations**:

- **#2 and #3 are single snapshots**: they show whether the buffer was full at the sampling instant and can miss bursty transfers. #1 and the kernel's sndbuf_limited are fractions of time since the connection started and are not affected.
- **"The network itself is the bottleneck" is not judged**: congestion-window limits (loss, insufficient bandwidth) are for the retransmission rate in `net_drops` and `tcp_retrans`; `tcp_tuning` only compares cwnd with the send buffer.
- **No conclusions from `app_limited`**: it is supposed to mean the sending application had nothing to send, but testing showed the kernel also sets it when the send buffer is too small, which is misleading.
- **Only ss output is read**: these timings need kernel 4.9+ and iproute2 4.15+; other users' processes need root and otherwise show as "unknown process".

Measured (VM):

| Scenario | Verdict |
| --- | --- |
| Default VM configuration | found that VirtualBox NAT does not negotiate window scaling: 5 remote connections had 64 KB windows, a ceiling of 231 Mbit/s at the p90 RTT of 2.3 ms, below the 1 Gbit NIC; also pointed out `rmem_max` was only 208 KB while UDP had dropped over 9 million packets since boot on full buffers |
| Receiver with a tiny SO_RCVBUF reading slowly | sender rwnd_limited 100% of the time; bottleneck placed on the receiver |
| Receiver with SO_RCVBUF=8 KB reading slowly / receiver with default buffers reading very slowly | both receiving processes found: the first as "the application set SO_RCVBUF, size fixed at 16 KB", the second as "autotuning still on, the application reads slowly"; the sender showed 100% rwnd_limited at the same time, consistent on both ends |
| Sender with SO_SNDBUF=16 KB, 10 ms delay on lo | the kernel counted no sndbuf_limited; skmem showed "send buffer 32 KB full, congestion window could hold 639 KB" |

### bcc on newer kernels

Distribution bcc compiles C into BPF at run time, so kernel upgrades break it easily. For example, Ubuntu 22.04's bcc 0.18 on the 6.8 HWE kernel: `runqlat` and `biolatency` fail to compile (`task_struct->state` was renamed `__state`, `request->rq_disk` was removed), and `offcputime` cannot attach its kprobe (`finish_task_switch` became `finish_task_switch.isra.0`).

So `runqlat`, `biolatency` and `offcpu_profile` fall back to bpftrace implementations when bcc fails, and say at the top of their output why bcc failed, so the model knows which backend produced the data. Notes:

- **Stable interfaces only**: the bpftrace scripts use sched/block tracepoints and wildcard kprobes and need no kernel headers.
- **No BEGIN/END probes**: Ubuntu 22.04's bpftrace 0.14 cannot use them (`END_trigger` error), so the scripts avoid them.
- **runqlat pid filter**: the bpftrace version cannot filter by pid and outputs a system-wide histogram, noted in the result.

`perfdiag tools run runqlat '{"duration":3}'` shows which backend the current host actually uses.

### Security model

- The model can choose only a **tool name** and three **bounded integer** parameters (`pid`, `duration`, `top_n`). Unknown fields, out-of-range values and non-existent PIDs are rejected and nothing runs.
- Command lines are argv arrays fixed in the code and are `exec`ed directly, without a shell. bpftrace scripts are fixed templates into which only validated integers are inserted.
- Every command has a hard timeout (sampling window plus 30 s). Tools that print their summary on Ctrl-C (tcpretrans) get SIGINT when time is up.
- At most 4 MB of output is kept in memory, and it is truncated by lines before going to the model (head and tail kept, the omitted amount noted). Folded stacks are aggregated locally; raw stacks are not sent to the model.
- `process_info` does not read `/proc/<pid>/cmdline`, to avoid sending secrets from command-line arguments to the model. Other tool output (hostnames, process names, IP:port) **is** sent to the model API; assess this before using it in sensitive environments.
- eBPF tools have overhead (especially system-wide `offcpu_profile` and `syscall_count`); the system prompt asks the model to prefer a pid and short windows.

## Eval: fault-injection scenarios

Diagnosis accuracy needs regression tests against reproducible faults. `perfdiag eval` injects faults into the host one by one, runs a diagnosis for each and scores the report. Run it after changing prompts or tools to see whether other scenarios got worse.

**The scenarios live in [linux-performance-lab](https://github.com/goldbeef/linux-performance-lab)**, not in this repository: 35 faults with known root causes across CPU, memory, disk, network and application bugs, plus a no-fault baseline. Each one also has a self-check (`lab verify`) that proves the fault really happens on the host, so a failed diagnosis is not a broken scenario. perfdiag used to ship 17 scenarios of its own; they moved to the lab in 2026-12 so that there is one set to maintain.

```bash
# Run as root on a disposable Linux VM; it changes tc, iptables and sysctls and generates load, all restored afterwards
git clone https://github.com/goldbeef/linux-performance-lab && export LAB_ROOT=$PWD/linux-performance-lab
sudo $LAB_ROOT/lab setup                              # tools and the lab's small C workloads
sudo env LAB_ROOT=$LAB_ROOT ./perfdiag eval -list    # list the scenarios
sudo env LAB_ROOT=$LAB_ROOT ./perfdiag eval -yes -max-turns 8 -max-duration 5 -o eval-base
sudo env LAB_ROOT=$LAB_ROOT ./perfdiag eval -yes -run 'udp|tcp' -repeat 3 # a subset, 3 runs each, to measure the pass rate
sudo env LAB_ROOT=$LAB_ROOT ./perfdiag eval -yes -health-check              # no symptom or PID given, as plain `perfdiag`; graded the same
sudo env LAB_ROOT=$LAB_ROOT ./perfdiag eval -yes -baseline eval-base/results.json   # compare with an earlier run; non-zero exit on regressions
```

Without `LAB_ROOT`, pass `-scenarios <lab>/scenarios`; perfdiag then derives `LAB_ROOT` from it. Reboot the VM before a full run: since-boot counters left by earlier runs are history the healthy baseline should not have to explain.

**Scoring**: a run passes only if all three hold.

1. **Keywords**: each scenario has a few `expect` lines; each line is a `|`-separated set of keywords (case-insensitive, regexps allowed), and the report must match one from every line. For example, conntrack table full must mention "conntrack" and one of "table full" / "nf_conntrack_max" / ….
2. **Expected tools**: some scenarios require a tool to have been called, e.g. `cpu_irq` for the softirq hot-spot.
3. **Model judge**: the injected root cause and the report go to a model that scores 0–10; ≥ 7 passes. The rubric is in `internal/eval/run.go`. Turn it off with `-no-judge`, or pick another judge model with `-judge-model`.

**Output**: the `-o` directory holds each run's full diagnosis report, setup log, `results.json`, and `summary.md` (pass rate, mean judge score, time, tokens, and regressions/improvements against a baseline).

**Adding a scenario**: add a `.sh` file to the lab's `scenarios/` (its README describes the lab-only `#@` lines and `verify()`). The `# key: value` header holds the symptom, root cause, `expect`, `tools`, `pid` (a pgrep pattern), `requires`, `warmup` and `ready`; the body defines `setup()` (starts the fault and keeps running; its whole process group is killed at the end) and `teardown()` (undoes system changes; runs on success, failure and Ctrl-C). The symptom can use `{pid}` or `{function_name}` placeholders, replaced at run time by the PID or the output of the script function of that name. If setup prepares data before the fault starts (writes files, fills caches), declare `# ready: N` and have setup `touch "$READY_FILE"` once the fault is running: perfdiag waits for that (at most N seconds) before the warmup, since a fixed warmup is too short on a slow disk and wasteful on a fast one. Any directory of such files works with `-scenarios <dir>`.

**First round** (2026-12-05, arm64 VM, kernel 6.8, gpt-5 for both diagnosis and judge, `-max-turns 8 -max-duration 5`, scenario texts in Chinese at the time): **13 / 16 passed** in 29 minutes, 750k tokens (47k per scenario on average). Of the 13 passes, 12 scored 10 and slow-peer 9.

The 3 failures (arp-unreachable 1, healthy 1, lock-contention 2) had the same cause: **traces of the previous scenario misled the model**. A leftover "nf_conntrack: table full" in dmesg, since-boot counters, and PSI avg60 still elevated right after the CPU scenario were taken as the current problem. In arp-unreachable, for instance, `drop_reasons` showed NEIGH_FAILED right then, yet the model blamed the conntrack table filling up minutes earlier. That run actually matched every keyword (the report mentioned ARP among the ruled-out causes); the judge marked it wrong, which shows keywords alone are not enough.

Two kinds of fixes followed:

- **Scenario isolation**: each scenario's `kernel_log` only shows kernel messages from after the scenario started (a display filter; dmesg is not cleared); between scenarios eval waits until PSI avg60 < 10% and load1 < CPUs/2; the healthy scenario runs first.
- **Prompt**: rank evidence by whether it is happening now. Rates in the sampling window, current occupancy and live tracing describe the present; since-boot totals, PSI avg60 and old log lines are only leads. When current evidence contains a cause that matches the symptom, that is the root cause.

**Verification after the fixes**: the 3 scenarios, 2 runs each, **6 / 6 passed**, all marked as improvements against the baseline. Judge scores: healthy 10 and 9, arp-unreachable 8 and 9, lock-contention 8 and 8; 280k tokens, 13 minutes. lock-contention still loses points for not naming "sleeping while holding the lock", because eBPF only sees C-level stacks.

During verification the OpenAI credits ran out (HTTP 429), which improved the framework too: a diagnosis that fails before its first tool call is recorded as an error (environment or API problem), counted neither as a failure nor as a regression, and two in a row abort the whole eval.

### Measured results

Test environment: VirtualBox VM, Ubuntu 22.04, 6.8 HWE kernel, 4 CPUs / 4 GB RAM, bcc 0.18, bpftrace 0.14; model OpenAI `gpt-5`; `-max-turns 8 -max-duration 5`. The symptoms were given in Chinese at the time; they are translated here.

| Scenario | Symptom given to the model | Turns / tool calls | Time | eBPF tools used | Verdict |
| --- | --- | --- | --- | --- | --- |
| CPU saturation (8 stress-ng workers on 4 CPUs) | API service P99 went from 20ms to 500ms | 3 / 11 | 1m02s | `cpu_profile` | correct; found stress-ng and its hot functions |
| IO latency (fio 4k random writes) | database write latency went up, with occasional timeouts | 3 / 10 | 1m30s | `biolatency` (bpftrace after bcc failed) | correct; found fio's PID and noted that the mean hides the tail |
| Health check (stress-ng --vm in the background) | none | 2 / 9 | 1m05s | none (triage was enough) | correct; CPU saturation, plus a warning about running without swap |
| Packet loss (netem 5% loss + 20ms delay on lo) | calls between services are sometimes slow and sometimes time out | 3 / 10 | 1m35s | `tcp_retrans` | correct; retransmits on 127.0.0.1:18080 |
| cgroup throttling (systemd CPUQuota=50%, with `-pid`) | this service responds slowly, but the host's CPU is not busy overall | 3 / 10 | 1m16s | none (`process_info` for the cgroup) | correct, high confidence: `nr_throttled` 349/349, host 87% idle |
| No-fault baseline (idle host) | none (health check) | 2 / 9 | 1m28s | none | no false positives: verdict "healthy", only two [note]s |
| UDP receive overflow (receiver SO_RCVBUF 4K, sender ~5000 packets/s) | the log collector occasionally loses logs, no application errors | 2 / 10 | 40s | none (`net_drops` in triage was enough) | correct, high confidence: RcvbufErrors 4102/s, ~90% of datagrams dropped; NIC, backlog and resource bottlenecks ruled out |
| Packet loss again (same as above, after qdisc analysis was added) | calls between services are sometimes slow and sometimes time out | 2 / 10 | 37s | none (`net_drops` in triage was enough) | correct, high confidence: the first piece of evidence was the netem on lo with its parameters, from `net_drops` |
| Firewall randomly dropping SYNs (iptables statistic drops 30% of SYNs to tcp/18080) | connecting to the local HTTP service sometimes takes over a second | 3 / 11 | 1m01s | `tcp_retrans` | correct, high confidence: quoted the exact iptables rule and explained the symptom with SYN retransmits and the 1 s initial RTO |
| Intermittent UDP loss (a burst every 14–15 s, normal otherwise) | the log collector now and then loses a batch of logs, no application errors | 2 / 10 | 1m47s | none (the model chose a 60 s `net_drops` window itself) | correct, high confidence: the timeline showed 4 bursts in 60 s of ~2988 packets each, a period of ~14–15 s, and the process. For comparison, a 5 s window showed `[ok]` and missed it |
| Misconfigured TCP (window scaling and receive autotuning off, `tcp_rmem` max 256 KB, 10 ms delay on lo) | copying large files between local services is very slow, only a few MB/s, the host is idle | 3 / 11 | 1m08s | none (called `tcp_tuning` in turn 2) | correct, high confidence: computed 64 KB / 10 ms ≈ 6.5 MB/s, matching the symptom; cited the rwnd_limited connections and the netem on lo |
| `perfdiag watch` trigger (same intermittent UDP scenario, bursts starting 20 s after watch) | the log collector now and then loses a batch of logs, no application errors (as the watch symptom) | 3 / 11 | 2m03s (from the trigger) | none | correct, high confidence: the `drop_udp` rule fired within 1 s of a burst; the model cited the 2987/s burst in the pre-trigger timeline, then used a 30 s `net_drops` window to find the 8 KB RCVBUF socket and its process. The 8 later bursts during the diagnosis were printed but not re-diagnosed. `-no-diagnose` for comparison: one event file for each of 3 bursts, times matching the sender's log |
| Unreachable next hop (UDP syslog to a non-existent address on the subnet, no ARP reply) | this host sends logs to syslog at 10.0.2.250 (UDP 514); the other side receives nothing, no application errors | 3 / 9 | 2m21s | `drop_reasons` (called in turn 2) | correct, high confidence: cited NEIGH_FAILED 44/s and NEIGH_QUEUEFULL 21/s, dropped during ARP resolution; supporting evidence: 93 UDP sends/s while the NIC sent only 4.4 pkt/s. `net_drops` showed `[ok]` in this scenario |
| One slow service (30ms only on packets for 127.0.0.1:19100; 19200 normal) | the gateway's calls to the order service (127.0.0.1:19100) are always tens of ms slow, calls to the user service (127.0.0.1:19200) are fast; both on this host, CPU idle | 2 / 11 | 1m12s | none (`tcp_conn` called during triage) | correct, high confidence: `tcp_conn` RTT 30.8 ms for 19100 vs 0.09 ms for 19200, plus the prio 1:3 netem 30ms on lo from `net_drops`; explained that the u32 filter steers only 19100's traffic into the delayed band, and that the delay is one-way so RTT is ~30 ms rather than 60 |
| Lock contention (16 Python threads on one lock, sleeping while holding it) | the Python service has very high request latency, but low CPU usage | 4 / 14 | 1m57s | `offcpu_profile`, `syscall_count`, `runqlat` | right direction, medium confidence: off-CPU stacks blocked on the Python lock and futex, but did not name "sleeping while holding the lock" as the direct cause |

**Known limitations**:
- **eBPF sees only C-level stacks**: it cannot tell which line of Python or Java holds a lock; that needs a language-level profiler such as py-spy or async-profiler.
- **RTT only from existing connections**: `tcp_conn` reads the RTT the kernel measured on existing TCP connections; paths without traffic cannot be measured, and there is no active probing (ping, handshake timing).
- **Not yet tested**: stronger memory pressure (needs swap), `syscall-storm`, the Claude backend, `-no-bpf` mode, the eval suite with the English scenario texts.

## Development

```
cmd/perfdiag/        CLI entry point (diagnose, watch, eval, tools)
internal/agent/      tool-use loop and system prompt (backend-independent)
internal/llm/        Provider interface; anthropicllm/ (Claude), openaillm/ (OpenAI-compatible)
internal/tools/      tool catalog, input validation, executor (timeouts / SIGINT / truncation), folded-stack aggregation
internal/watch/      per-second sampling, trigger rules, timelines
internal/eval/       fault-injection scenarios, scoring, summaries
internal/report/     Markdown report rendering
scenarios/           manual fault-injection script
```

- `make test` also runs on a Mac: tool tests use a fake runner and a fake procfs; the agent and both backends are tested against local fake API servers.
- To try the real commands on a Mac, use Docker Desktop: `docker run --rm --privileged --pid=host -v $PWD/bin:/b ubuntu:24.04 ...`. bpftrace works on the linuxkit kernel; bcc needs kernel headers, so use a Lima / OrbStack VM or a cloud host (kernel ≥ 5.8 with BTF) for it.

## Roadmap

- [x] Interactive follow-ups (`-i`)
- [ ] Save sessions and resume them later (`perfdiag resume <id>`), for before/after comparisons of a fix
- [x] qdisc drops and configuration (netem, tbf, …), part of `net_drops`
- [x] eBPF drop reason tracing (`drop_reasons`)
- [x] `tcp_conn`: RTT, retransmits and RTO backoff per peer
- [x] `cpu_irq`: interrupt/softirq concentration, CPU throttling
- [x] Automated regression runs over a fault-scenario library with per-report scores (`perfdiag eval`: keywords + expected tools + model judge, baseline comparison)
- [ ] Generate bpftrace scripts dynamically, with safety checks (probe allowlist, no writes, bounded map sizes)
- [ ] K8s: DaemonSet deployment, resolve PIDs and cgroups from Pod names
- [x] Monitoring mode (`perfdiag watch`): per-second sampling, automatic diagnosis when a rule fires
- [ ] Prometheus integration: feed the metric trends before a diagnosis in as context
