# perfdiag — AI 性能诊断助手（eBPF + LLM）

描述一个现象，例如“这个服务 P99 抖动”。LLM agent（Claude，或 OpenAI 及兼容接口）会在本机挑选并执行只读诊断工具（sysstat / procps / bcc / bpftrace），根据输出继续追查，最后生成一份 Markdown 诊断报告。

方案来源：`../side-project-ideas.md` 的 PT1。本仓库是其中的 MVP：CLI、22 个内置安全诊断工具、超时和输出截断、Markdown 报告。

## 启动与使用

eBPF 只能在 Linux 上运行。流程是：在 Mac 上编译，把程序拷到 Linux 主机，再在 Linux 上运行。

### 1. 在 Mac 上编译

```bash
cd ai-performance-assistant
make test                       # 可选：跑单元测试
make linux                      # 生成 bin/perfdiag-linux-amd64 和 bin/perfdiag-linux-arm64
```

### 2. 拷到 Linux 主机

```bash
# 先在目标机上执行 uname -m 确认架构：x86_64 用 amd64，aarch64 用 arm64
scp bin/perfdiag-linux-amd64 scenarios/inject.sh <user>@<host>:~/

# VirtualBox 虚拟机通常做了 SSH 端口转发，例如宿主机 1022 → 虚拟机 22：
scp -P 1022 bin/perfdiag-linux-amd64 scenarios/inject.sh <user>@127.0.0.1:~/
ssh -p 1022 <user>@127.0.0.1
```

### 3. 在 Linux 上安装依赖、配置模型、运行

```bash
# 依赖（Ubuntu/Debian）。stress-ng 和 fio 只在跑故障场景时需要
sudo apt install -y procps sysstat iproute2 bpfcc-tools bpftrace stress-ng fio
mv perfdiag-linux-amd64 perfdiag && chmod +x perfdiag inject.sh

# 模型后端（任选其一）。建议写进 ~/.bashrc，不要贴到聊天或提交到 git
export OPENAI_API_KEY=sk-proj-...   # OpenAI；只设置了它时自动使用 openai 后端
ant auth login                      # Claude；或 export ANTHROPIC_API_KEY=...

# 诊断。eBPF 工具和 dmesg 需要 root；sudo -E 把 API key 等环境变量带进 root 环境
sudo -E ./perfdiag "API 服务 P99 从 20ms 涨到 500ms"

# 指定可疑进程、补充背景、打印思考过程、指定报告路径
sudo -E ./perfdiag -pid 1234 -context "昨天刚发版" -v -o report.md "接口偶发超时"

# 现象描述也可以从 stdin 读
echo "磁盘写入很慢" | sudo -E ./perfdiag -

# 没有 root 权限时只用传统工具，不用 eBPF
./perfdiag -no-bpf "机器很卡"

# 控制费用：换便宜模型、限制轮次和采样时长
sudo -E ./perfdiag -model gpt-5-mini -max-turns 8 -max-duration 5 "CPU 很高"
```

报告默认写到当前目录的 `perfdiag-report-<时间>.md`，结论部分同时打印到终端。

### 不知道怎么描述问题：体检模式

现象描述不需要很精确。无论描述是什么，模型都会先做一遍全面分诊，描述只是给它指一个优先排查的方向。模糊的说法也能用：

```bash
sudo -E ./perfdiag "感觉机器有点慢，帮我全面检查一下"
sudo -E ./perfdiag -pid 1234 "这个进程最近表现异常"
sudo -E ./perfdiag "监控显示负载告警"
sudo -E ./perfdiag -context "下午 3 点发版后开始" "接口偶尔变慢"
```

写描述时可以想想这几个问题，知道几个写几个：谁觉得慢（用户反馈、告警、ssh 很卡）？什么指标异常（P99、超时、load、CPU）？涉及哪个进程（填 `-pid`）？什么时候开始、变化了什么（填 `-context`）？是持续的还是偶发的？

**完全说不清楚时，不写描述，直接进入体检模式：**

```bash
sudo -E ./perfdiag                    # 全机体检
sudo -E ./perfdiag diagnose -pid 1234 # 全机体检，并重点检查 1234 进程及其 cgroup
```

体检模式按 USE 方法逐项检查 CPU、内存、磁盘、网络和内核日志，只在发现可疑信号时才用 eBPF 下钻。报告标题是“性能体检报告”，分为以下几节：

- **健康状况**：一句话总评（健康 / 有风险 / 有问题）及依据。
- **发现的问题**：按 [严重] / [警告] / [提示] 分级，每条附证据数字和可能的影响。
- **资源概览**：表格，列出每类资源的利用率、饱和度、错误和结论。
- **建议**：按优先级排列。
- **未覆盖的检查**：这次没能检查到的内容，例如工具失败、权限不足、采样窗口太短。

### 看完报告想接着问：交互式追问

加 `-i`，报告写完后不退出，进入 `追问>` 提示符，在**同一个对话**里继续提问：

```bash
sudo -E ./perfdiag -i -pid 7273 "Python 服务请求延迟很高，但 CPU 使用率很低"
...（诊断过程和报告）...

追问> 持锁的线程在做什么？
── follow-up 1 turn 1/6: thinking…
   ▶ offcpu_profile {"duration":10,"pid":7273}
...（回答）

追问> 加大线程池能解决吗？
...（直接根据已有证据回答，不一定调用工具）

追问>            ← 直接回车、exit 或 Ctrl-D 退出
```

- **模型记得之前的所有证据**：追问时它会自己判断是直接根据已有数据回答，还是重新采样。系统会告诉模型距离诊断开始已经过了多久，提醒它旧数据可能过时，问的是“现在”的状态时要重新采样。
- **每次追问有独立的轮次预算**：由 `-follow-up-turns` 控制，默认 6 轮，同样是最后一轮禁止调用工具、强制回答。`-timeout` 对首轮诊断和每次追问分别生效。
- **Ctrl-C 只中断当前这一步**：诊断或追问过程中按 Ctrl-C，只中断正在进行的那一步，已采集的证据会保留，还可以继续追问。在 `追问>` 提示符下按 Ctrl-C 才会退出程序。
- **诊断出错也能接着来**：首轮诊断如果因为网络中断、超时或 Ctrl-C 没写完报告，加了 `-i` 时不会直接退出，而是进入追问模式。输入“继续”，模型会基于已经采集的证据接着诊断并写出完整报告，不用从头重跑。
- **报告会实时更新**：每次追问结束都会重写报告文件。追问以“追问 1：……”“追问 2：……”的章节追加在原报告后面；附录里的工具调用记录多了一列“阶段”，标明每次调用属于首轮诊断还是哪次追问。
- **注意费用**：每次追问都会把完整的对话历史（包括之前所有工具的输出）再发给模型一遍，所以追问越多，每次调用越贵。Claude 后端有提示缓存，重复部分费用较低；OpenAI 也会自动缓存较长的前缀。

适合追问的问题：

| 类型 | 举例 |
| --- | --- |
| 深挖某个结论 | “futex 等待是哪个锁？”“这个进程的 off-CPU 时间都花在哪？” |
| 验证修复 | “我把 cpu.max 调到 2 核了，现在还被限流吗？” |
| 排除假设 | “会不会是磁盘的问题？”“能排除网络吗？” |
| 解释报告 | “nr_throttled 是什么意思？”“这个直方图怎么看？” |
| 要具体命令 | “怎么持续监控这个指标？” |

### 偶发问题：监控模式（`perfdiag watch`）

问题隔很久才出现一次（“每隔几十分钟卡一下”）时，单次诊断最多采样 120 秒，碰不上。`watch` 在后台每秒读一次计数器，规则触发时自动发起诊断，并把触发前的逐秒时间线交给模型：

```bash
# 一直监控，出现异常时自动诊断；默认最多诊断 3 次，两次之间冷却 10 分钟
sudo -E ./perfdiag watch "接口偶尔超时" -dir /var/tmp/perfdiag

# 只记录事件和前后时间线，不调用模型（不花钱，默认不限次数，适合先挂一晚上看看）
sudo ./perfdiag watch -no-diagnose -dir /var/tmp/perfdiag

# 查看和调整规则：name=阈值、name=阈值:持续秒数、name=off
./perfdiag watch -list-rules
sudo -E ./perfdiag watch -rule mem_pressure=25:5 -rule cpu_saturated=off
```

**采样的指标**：都是读 `/proc`、`/sys` 文件，每秒一次，开销可以忽略。

| 类别 | 指标 |
| --- | --- |
| CPU | 利用率、iowait、steal、PSI cpu |
| 内存 | PSI memory（some/full）、MemAvailable、直接回收（allocstall、pgscan_direct）、refault、OOM kill |
| 磁盘 | PSI io、各磁盘中最大的 await 和利用率 |
| 网络 | 和 `net_drops` 时间线相同的丢包分类（网卡、softnet、UDP、listen 队列、TCP 内存、conntrack）、TCP 重传率 |

**默认规则**：阈值偏保守，每条都对应用户能感受到的问题。

| 规则 | 条件 |
| --- | --- |
| `cpu_pressure` / `cpu_saturated` / `cpu_steal` | PSI cpu ≥ 50% 持续 5 秒 / 利用率 ≥ 95% 持续 30 秒 / steal ≥ 10% 持续 10 秒 |
| `cpu_irq_hot` | 任一核处理硬中断和软中断的时间 ≥ 50%，持续 5 秒 |
| `mem_pressure` / `low_memory` | PSI memory ≥ 10% 持续 2 秒 / MemAvailable ≤ 5% 持续 5 秒 |
| `direct_reclaim` / `oom_kill` | 出现一次就触发 |
| `io_pressure` / `disk_latency` | PSI io ≥ 50% 持续 5 秒 / await ≥ 100ms 持续 3 秒 |
| `drop_*` | 网卡丢包 ≥ 10/s；其他各类丢包出现就触发 |
| `tcp_retrans` | 重传率 ≥ 5% 持续 3 秒（每秒发送不到 100 个段时不计算） |

**触发之后**：

- 每条规则每次异常只触发一次，异常消失后才会再次触发。
- 正在诊断或处于冷却期（`-cooldown`，默认 10 分钟）时，新事件只打印出来，不再诊断。达到 `-max-diagnoses`（默认 3）后退出，用来控制模型费用。
- 诊断的现象描述里写明触发的规则和数值，上下文里附带触发前 60 秒（`-before`）的逐秒时间线。prompt 提醒模型：异常可能在诊断开始前就结束了，当前采样正常不能说明没有问题，要结合时间线和开机以来的累计值分析，并说明下次异常时应该采集什么。
- 报告写到 `-dir` 下的 `perfdiag-watch-<时间>-<规则>.md`，包含触发前的时间线、诊断结论和触发后的时间线（诊断期间继续采样，可以看出异常是否已经恢复）。`-no-diagnose` 时写 `perfdiag-event-*.md`，只有前后时间线。
- Ctrl-C 或 `-duration` 到期时，会等正在进行的诊断写完报告再退出。

### 调试单个工具

不经过模型，直接运行某个工具，用来确认它在这台主机上可用：

```bash
./perfdiag tools list                               # 列出全部工具及参数
sudo ./perfdiag tools run runqlat '{"duration":5}'
sudo ./perfdiag tools run process_info '{"pid":1234}'
```

### 跑故障场景（开两个终端）

```bash
# 终端 1：注入故障，持续 300 秒
sudo ./inject.sh cpu-saturation 300     # 也可以换成 io-latency、memory-pressure、net-loss 等，见下文“评测”

# 终端 2：开始诊断
sudo -E ./perfdiag "服务响应变慢" -o cpu.md
```

### 没有 Linux 虚拟机：在 Mac 上用 Docker 跑

可以跑通完整流程，但 eBPF 部分只有 bpftrace 能用。bcc 工具需要内核头文件，在 Docker Desktop 的 linuxkit 内核上装不上。

```bash
make linux
docker run --rm -it --privileged --pid=host -e OPENAI_API_KEY \
  -v "$PWD/bin":/b ubuntu:24.04 bash

# 进入容器后：
apt-get update && apt-get install -y procps sysstat iproute2 bpftrace stress-ng
stress-ng --cpu 20 --timeout 300s &                  # 可选：制造 CPU 饱和
/b/perfdiag-linux-arm64 "API 服务 P99 很高"          # Apple 芯片用 arm64，Intel Mac 用 amd64
```

常用参数（`perfdiag diagnose -h` 查看全部）：

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `-pid` | — | 怀疑的目标进程 |
| `-context` | — | 额外背景：服务类型、最近变更、监控数字 |
| `-provider` | `auto` | `anthropic` / `openai`；auto：只有 `OPENAI_API_KEY` 时用 openai，否则用 anthropic |
| `-model` | 按后端 | anthropic：`claude-opus-5-5`；openai：`$OPENAI_MODEL`，未设置时为 `gpt-5` |
| `-base-url` | `$OPENAI_BASE_URL` | openai 后端的地址，用来接兼容接口 |
| `-effort` | 按后端 | anthropic：low…max，默认 high；openai：作为 `reasoning_effort` 发送，默认不发送（非推理模型会拒收这个参数） |
| `-max-turns` | 15 | 模型调用轮次上限，最后一轮强制写报告 |
| `-max-duration` | 30 | 单工具采样窗口上限（秒） |
| `-max-long-duration` | 120 | 只读计数器的工具（`net_drops`）的采样窗口上限（秒），用来抓偶发问题 |
| `-max-output` | 8000 | 单次工具输出回传给模型的字节上限 |
| `-no-bpf` | false | 只用传统工具（无 root / 无 BPF 环境） |
| `-o` | `perfdiag-report-<时间>.md` | 报告路径，`-` 输出到 stdout |
| `-v` | false | 打印模型思考摘要 |

## 工作方式

```
现象描述 ──► Claude (tool use, adaptive thinking)
                │  ▲
     tool_use   │  │ tool_result（截断后的输出 / 错误）
                ▼  │
           tools.Registry ── 校验参数 ── 固定 argv，无 shell ──► vmstat / bcc / bpftrace …
                │
                ▼
        Markdown 报告：结论 / 证据 / 分析 / 建议 / 后续排查 + 附录（全部原始输出）
```

- **方法论写进 system prompt**（`internal/agent/prompt.go`）：先跑“60 秒分析清单”分诊，再对每类资源套用 USE 方法（利用率、饱和度、错误），然后用 eBPF 下钻；每条结论都要引用工具输出里的数字。
- **同一轮的多个工具并发执行**（默认并发 4），结果按调用顺序回传。
- **轮次预算**：倒数第二轮在工具结果后追加提示，最后一轮设置 `tool_choice: none`，保证一定产出报告。
- **报告附录**保存每次调用的参数、耗时和原始输出，方便人工复核模型结论。
- **模型后端可替换**（`internal/llm`）：agent 只依赖 `Provider` 接口，各后端自己维护对话历史的原始格式。
  - `anthropicllm`：Claude Messages API（官方 Go SDK），开启 adaptive thinking、effort、自动 prompt caching 和 server-side refusal fallback；thinking 块原样保留在历史里。
  - `openaillm`：Chat Completions + function calling，直接用 net/http，对 429/5xx 自动重试。工具错误以 `ERROR:` 前缀回传（这个 API 没有 is_error 字段）。

### 使用 OpenAI 兼容接口

```bash
# OpenAI
export OPENAI_API_KEY=sk-...
sudo -E ./perfdiag "接口 P99 抖动" -model gpt-5 -effort medium

# DeepSeek / 通义千问 / 本地 vLLM、Ollama 等兼容接口
sudo -E ./perfdiag -provider openai -base-url https://api.deepseek.com/v1 -model deepseek-chat "磁盘写入慢"
sudo -E ./perfdiag -provider openai -base-url http://localhost:11434/v1 -model qwen3 "内存一直涨"
```

模型必须支持 function calling（tool calls），并且最好支持一轮发起多个调用。诊断质量很依赖模型的推理能力，小模型容易跳过分诊或编造数字。

## 内置工具

| 工具 | 来源 | 参数 | 用途 |
| --- | --- | --- | --- |
| `system_overview` | uptime, uname, nproc, PSI | — | 负载、内核、CPU 数、cpu/memory/io 压力 |
| `kernel_log` | dmesg（root） | — | OOM、hung task、硬件和网络错误 |
| `vmstat` | procps | duration | 运行队列、内存、swap、IO、上下文切换 |
| `mpstat` | sysstat | duration | 每 CPU 利用率、%steal、%soft |
| `pidstat` | sysstat | pid?, duration | 进程/线程 CPU、IO、自愿/非自愿切换 |
| `iostat` | sysstat | duration | 每盘 IOPS、吞吐、await、队列、%util |
| `free_memory` | free + /proc/meminfo + /proc/vmstat | duration | 可用内存，以及 page cache 分析：Active/Inactive(file) 构成、不能直接释放的部分（Shmem、dirty、mapped）、回收动态（refault、kswapd 和直接回收、major fault） |
| `net_dev` | sar -n DEV | duration | 网卡吞吐 |
| `tcp_stats` | /proc/net/tcp{,6} + sar -n TCP,ETCP + ss -s | duration | 连接状态分析（TIME_WAIT 端口耗尽、CLOSE_WAIT 泄漏、SYN_SENT 等堆积），连接速率、重传 |
| `net_drops` | /sys/class/net 统计 + ethtool -S/-g + tc -s qdisc + softnet_stat + /proc/net/snmp、netstat（即 `netstat -s` 的数据源）+ conntrack 统计 + iptables-save -c / nft | duration | 按层定位丢包和错误：网卡 ring 溢出、物理层错误、qdisc 丢包和限速（含 netem）、内核 backlog、UDP 缓冲区溢出、TCP 重传率、accept 队列溢出、socket 内存不足、conntrack 表满、防火墙规则丢包；UDP 丢包时列出是哪个 socket/进程 |
| `tcp_tuning` | /proc/sys/net + 网卡速率 + ss -tinmp | — | TCP 缓冲区和窗口参数是否合理：按带宽时延积估算单连接吞吐上限；检查未协商窗口缩放的连接；区分三种缓冲瓶颈（对端接收窗口、本机发送缓冲、本机接收缓冲），并按进程汇总 |
| `tcp_conn` | ss -tinop（采样两次）+ ss -tln | pid?, duration, top_n | 按对端看 TCP 健康度：srtt 分布和 minrtt（基线延迟）对比、抖动、窗口内重传率、DSACK 误重传、正处于 RTO 退避的连接，并给出所属进程 |
| `cpu_irq` | /proc/interrupts、/proc/softirqs、/proc/stat（采样两次）+ /proc/irq/*/smp_affinity_list + 网卡队列和 rps_cpus + cpufreq、thermal | duration | 中断和软中断是不是集中在某个核上：每核的硬中断和软中断时间、各类软中断（NET_RX、TIMER、BLOCK…）按核的速率、最忙的硬件中断及其亲和性、网卡队列数、RPS 掩码（含 lo）、irqbalance；CPU 当前频率和最大频率、governor、频率上限、温度降频计数 |
| `drop_reasons` | bpftrace（tracepoint `skb:kfree_skb`） | duration, top_n | 内核每丢一个包都记一次：按丢包原因（5.17+，如 NETFILTER_DROP、SOCKET_RCVBUFF、NEIGH_FAILED）、丢包的内核函数和协议统计，并解释每种原因；能覆盖没有计数器的丢包路径 |
| `process_info` | /proc + cgroup | pid | 进程状态、limits、sched、fd、cgroup CPU 限流和内存上限 |
| `runqlat` | bcc，失败时改用 bpftrace | pid?, duration | 调度排队延迟直方图 |
| `biolatency` | bcc，失败时改用 bpftrace | duration | 每盘块 IO 延迟直方图 |
| `cpu_profile` | bcc profile（eBPF） | pid?, duration, top_n | on-CPU 火焰图数据，聚合成 Top 进程/函数/栈 |
| `offcpu_profile` | bcc offcputime，失败时改用 bpftrace | pid?, duration, top_n | 阻塞栈（锁、IO、sleep），按阻塞时间排序 |
| `tcp_retrans` | bcc tcpretrans -c（eBPF） | duration | 按连接统计重传 |
| `syscall_count` | bpftrace（eBPF） | pid?, duration | 按进程或按 syscall 计数 |
| `direct_reclaim` | bpftrace（eBPF） | pid?, duration, top_n | 哪些进程卡在内存回收里、卡了多久：全局直接回收、cgroup（memcg）回收、直接内存规整、回收被 throttle |

### 工具选择逻辑

代码里没有写死“什么情况调用什么工具”。每一轮调用哪些工具，由模型根据三样东西决定：system prompt 里的方法论（先分诊，再按 USE 逐项检查，最后用 eBPF 下钻）、每个工具的描述，以及上一轮工具输出里出现的异常信号。

**第一阶段：分诊。** 第 1 轮通常会把 60 秒分析清单（`system_overview`、`kernel_log`、`vmstat`、`mpstat`、`pidstat`、`iostat`、`free_memory`、`net_dev`、`tcp_stats`、`net_drops`）一次性并发跑完。现象描述会影响优先级，但 prompt 要求不能完全跳过分诊，因为用户描述的症状常常是另一个资源出问题引起的。

**第二阶段：按信号下钻。**

| 分诊阶段看到的信号 | 下钻工具 | 想回答的问题 |
| --- | --- | --- |
| 运行队列 r 大于核数、PSI cpu 高、P99 抖动 | `runqlat` | 线程等 CPU 等了多久，延迟分布是什么样 |
| CPU 利用率高，想知道是哪段代码 | `cpu_profile` | on-CPU 热点：哪个进程、哪个函数、哪条调用栈 |
| CPU 不忙但请求还是慢、线程在等待 | `offcpu_profile` | 线程阻塞在哪里：锁、IO、sleep、epoll |
| 磁盘 await 或队列深度高、iowait 高 | `biolatency` | IO 延迟分布，平均值掩盖了多少尾部延迟 |
| 调用某个服务慢或超时，想知道是哪个对端、网络延迟多少 | `tcp_conn` | 哪个对端 RTT 高、是物理距离还是排队、有没有重传或卡在 RTO |
| `tcp_stats` 里 retrans/s 大于 0，或 `net_drops` 显示重传率高 | `tcp_retrans` | 重传发生在哪些连接上（地址和端口） |
| mpstat 里某个核的 %soft 或 %irq 很高、其他核很闲；收包处理像是被 CPU 卡住 | `cpu_irq` | 是哪类软中断、哪个设备的中断压在这个核上；原因是网卡单队列、中断亲和性还是 RPS 掩码 |
| 计算明显变慢，但 CPU、内存、IO 都不饱和 | `cpu_irq` | CPU 是否被降频：governor、频率上限、温度降频 |
| %sys 高、上下文切换多 | `syscall_count` | 哪个进程、哪种 syscall 在刷屏 |
| `free_memory` 显示 allocstall、pgscan_direct、compact_stall，memory PSI 高，或 cgroup 的 `memory.events` 里 high/max 在增长 | `direct_reclaim` | 哪些进程在回收里卡住、每次卡多久、一共卡了多久 |
| `net_drops` 看不出是哪一层丢的（只有 IP discards、rx_dropped），或者用户说丢包但计数器都没动 | `drop_reasons` | 内核为什么丢这个包、在哪个函数丢的 |
| 吞吐低：大文件传输慢、跨机房复制延迟大，而 CPU、丢包都正常 | `tcp_tuning` | 是不是缓冲区或窗口参数限制了单连接吞吐 |
| 给了 `-pid`，或者怀疑是容器 | `process_info` | 进程状态、fd 数量、cgroup 的 CPU 限流和内存上限 |

**不下钻的情况：**

- **分诊已经能说明问题**：比如 pidstat 直接显示某个进程占满了所有核。模型会提前结束，并在报告里说明为什么没有下钻。
- **工具失败**：比如没装 bcc、没有 root 权限。模型改用已有的证据，并在报告里写明缺了哪些数据。
- **轮次预算用完**：最后一轮强制写报告，不再调用任何工具。

**你可以这样影响工具选择：**

| 方式 | 效果 |
| --- | --- |
| 描述写得具体，比如“磁盘写入慢” | 优先往磁盘方向下钻 |
| `-pid 1234` | pidstat、runqlat、cpu_profile 等只看这个进程，并会用到 `process_info` |
| `-context "跑在 K8s 里"` | 更倾向检查 cgroup 限流 |
| `-no-bpf` | 禁用所有 eBPF 工具，只做分诊 |
| `-max-turns` 设小 | 下钻的轮次变少 |

某次诊断具体调用了哪些工具，可以看报告末尾的“附录：工具调用记录”。加 `-v` 运行，还能在终端看到模型每一轮的思考摘要。

**目前覆盖不到的场景**：网络 RTT 和拥塞窗口、内存泄漏趋势、文件系统层面的延迟。遇到这类问题，模型只能从侧面推断。

### page cache 分析（`free_memory`）

`free` 里的 buff/cache 大并不说明内存紧张：内核会把空闲内存拿来做页缓存，需要时再回收。`free_memory` 在原始的 `/proc/meminfo` 之前加了一段计算好的分析，让模型能区分“缓存只是占着空闲内存”和“缓存不够用、正在抖动”：

| 部分 | 内容 | 用来判断 |
| --- | --- | --- |
| 构成 | Active(file) 和 Inactive(file) 的大小、占内存比例、inactive:active 比值 | 热数据有多少；inactive 链表还有多少可以低代价回收 |
| 不能直接释放的部分 | Shmem（tmpfs、共享内存）、Dirty + Writeback、Mapped、Unevictable；dirty 阈值按 `vm.dirty_*` 估算 | `free` 的 buff/cache 高估了多少可回收内存；写入会不会被限流 |
| 回收动态 | 采样窗口内两次 `/proc/vmstat` 的差值：workingset refault、pgscan/pgsteal（kswapd 和直接回收分开统计）、回收效率、pgactivate/pgdeactivate、major fault | 缓存是不是在抖动；有没有线程卡在直接回收上 |
| 信号 | 自动标出 `[warn]` / `[info]`，例如缓存抖动（refault ≥ 100 页/秒）、直接回收、回收进行中但 inactive 链表太小、Shmem 占比高、dirty 接近限流阈值 | 给模型现成的结论线索，同时保留原始数字供核对 |

### 直接回收分析（`free_memory` + `direct_reclaim`）

空闲内存低于 zone 的 low 水位时，kswapd 在后台回收；低于 min 水位时，申请内存的线程必须**自己**先回收（必要时还要做内存规整），然后才能继续执行。这段等待就是直接回收，会直接表现为业务延迟。分析分两层：

**第一层：`free_memory` 里的“Direct reclaim analysis”**（不需要 root，分诊时就会跑到）

- 采样窗口内的回收速率：allocstall（任务进入直接回收的次数）、pgscan/pgsteal_direct 和回收效率、pgscan_direct_throttle、compact_stall/success/fail。
- **开机以来的累计值**：窗口内没有、但开机以来有，说明问题可能是间歇性的。
- memory PSI（some/full avg10）。
- 每个 zone 的空闲页和 min/low/high 水位对比。**按整个 node 判断**：单个 zone 低于水位，但其他 zone 还有空闲时，分配会自动退到其他 zone，所以只给 `[info]`，不会误报。arm64 上大部分内存在 DMA zone，Normal zone 经常低于 low 水位，就是这种情况。
- 信号：直接回收、回收效率低（没有 swap 时匿名内存不能回收，只能回收文件缓存）、回收被 throttle、直接内存规整多数失败（内存碎片化）、PSI full 高、node 低于 min 水位。

**注意**：内核不把 cgroup 限额（memory.high/max）引起的回收计入 `/proc/vmstat`。所以容器里频繁回收时，`free_memory` 可能显示 `[ok]`，这时要看 `process_info` 里 cgroup 的 `memory.events`（high/max 计数）和 `memory.pressure`。

**第二层：eBPF 工具 `direct_reclaim`**，用来定位到进程

- 挂载 `vmscan:mm_vmscan_direct_reclaim_*`（全局直接回收）、`vmscan:mm_vmscan_memcg_reclaim_*`（cgroup 回收）、`compaction:mm_compaction_try_to_compact_pages`（直接内存规整）、`vmscan:mm_vmscan_throttled`（回收被 throttle）。
- 输出：
  - 回收延迟直方图；
  - 按进程排名的回收次数、总耗时、平均和最大耗时、回收页数；
  - 申请内存的 order 分布：大于 0 表示要的是连续的大块内存；
  - throttle 原因；
  - 短命进程（每个请求或每次循环一个新 pid）会按命令名合并汇总。
- 先通过 tracefs 检查内核有哪些 tracepoint，只挂载存在的，旧内核缺少的部分会在输出里注明。

实测：在虚拟机上建一个 `MemoryHigh=100M` 的 cgroup，在里面循环读 600 MB 文件。5 秒内抓到 28943 次 memcg 回收，分布在 17 个 `cat` 进程里，单次 4～16µs，总计 254 ms，和 cgroup `memory.events` 里 high 计数的增长对得上。这时系统层面的 `free_memory` 显示无压力，正好说明了上面的注意事项。

旧内核（5.9 之前）没有 `workingset_refault_file`，会自动改用 `workingset_refault`；某个计数器不存在时，对应行显示“不可用”。

### 网络丢包分析（`net_drops`）

包可能丢在收发路径的任何一层，每一层的原因和处理方法都不一样。`net_drops` 在采样窗口前后各取一次快照，按层给出每秒速率和开机以来的累计值，并把结论（`[warn]` / `[info]` / `[ok]`）放在输出最前面，这样输出被截断时结论也不会丢：

| 层 | 数据来源 | 关注的计数器 | 典型原因 |
| --- | --- | --- | --- |
| 网卡 | `/sys/class/net/*/statistics` | rx_missed/fifo/over_errors | ring 满了：主机来不及收包，或 ring 太小（输出里附带 `ethtool -g` 的当前值和最大值） |
| | | rx_crc/frame/length_errors、tx_carrier_errors | 物理层：网线、光模块、端口、双工不匹配 |
| | | rx_dropped、tx_dropped | 包已经交给内核后被丢弃，或发送队列满 |
| 驱动 | `ethtool -S`（只看物理网卡） | 名字里带 drop/miss/err/no_buf 等的计数器，例如按队列统计的丢包 | 驱动层的 ring 或缓冲区耗尽 |
| qdisc（出口排队） | `tc -s qdisc show` | 每个 qdisc 的 dropped、overlimits、requeues、backlog | tbf/htb 等限速超出配置速率；fq_codel/cake 等 AQM 丢包说明链路已饱和；pfifo 队列满；**netem 人为注入丢包/延迟**（不论有没有流量都告警，并打印配置参数） |
| 内核 backlog | `/proc/net/softnet_stat` | dropped、time_squeeze，按 CPU 统计 | 单个 CPU 的接收队列满了（netdev_max_backlog），软中断预算不够用 |
| 协议栈 | `/proc/net/snmp`、`/proc/net/netstat` | UDP RcvbufErrors/SndbufErrors/NoPorts；TCP 重传率（区分快速重传、RTO 超时和 SYN 重传）；ListenOverflows/ListenDrops；TCPBacklogDrop、RcvQDrop、RcvPruned；TCPAbortOnMemory | 应用读得太慢或缓冲区太小、accept 太慢、TCP 内存不足 |
| conntrack | `nf_conntrack_count / max`；`/proc/net/stat/nf_conntrack`（没有时用 `conntrack -S`） | 使用率（≥ 90% 告警）；drop、early_drop、insert_failed、invalid 的速率 | drop/early_drop：表满，新连接被丢；insert_failed：并发插入冲突被丢，常见于 UDP DNS 并发查 A/AAAA（Kubernetes 的 5 秒 DNS 超时）；invalid：状态不合法的包，配合 `--ctstate INVALID -j DROP` 规则会被丢 |
| 防火墙规则 | `iptables-save -c`、`ip6tables-save -c`、`nft list ruleset` | 每条 DROP/REJECT 规则和 DROP 默认策略的包计数，按窗口内速率排序 | 规则拦掉了正常流量，例如误配的 deny 规则、默认策略 DROP |

补充说明：

- 发现 UDP 丢包时，会自动执行 `ss -uanpm`，列出 drops 不为 0 的 socket 和对应进程。
- **偶发丢包**：默认 5 秒的窗口很可能正好错过偶发的丢包。为此做了三件事：
  - **逐秒时间线**：窗口内每秒读一次 `/proc`、`/sys` 里的丢包计数（只读文件，开销很小），按类别（网卡、backlog、UDP、listen 队列、TCP 接收内存、conntrack、IP discards、重传）列出哪一秒丢了多少、带本地时间，可以直接和应用日志的报错时间对照；并判断丢包是持续的（≥80% 的秒数有丢包）还是突发的（≤30%）。驱动、qdisc 和防火墙计数要调用命令，只在窗口首尾各读一次。
  - **允许长窗口**：`net_drops` 只读计数器，窗口长只是多等一会儿，所以它有单独的上限（默认 120 秒，用 `-max-long-duration` 调整），不受 `-max-duration` 限制。prompt 要求遇到“偶尔”这类症状时用 30～120 秒的窗口。
  - **窗口内没丢不等于没问题**：开机以来不为 0、窗口内没有增长的计数器会单独列出，并附上开机时长，便于估算频率；prompt 要求这时重跑更长的窗口，或者在报告里写明“间歇性、本次未观察到”，不能据此排除网络问题。
- 防火墙规则计数需要 root，没有权限时会注明。iptables-nft 的规则同时出现在 `iptables-save` 和 `nft` 里，按表名去重，不会重复计算。nft 里没有 `counter` 的 drop 规则无法计量，只统计条数。
- qdisc 按类型解释：mq/mqprio 的统计是子队列之和，只看子队列，避免重复告警；默认的 noqueue（veth、lo 等）只计数不列出。
- 除防火墙规则计数外都不需要 root。哪个命令没装或没权限，就跳过对应的层并注明，其他层照常输出。

实测（虚拟机，只在 loopback 上注入故障）：

| 场景 | `net_drops` 的结论 |
| --- | --- |
| 空闲机器 | `[ok]`，读到 e1000 的 46 个驱动计数器，ring 256/4096 |
| UDP 接收端读得太慢（SO_RCVBUF 4K） | UDP 接收缓冲区溢出，和 `ss` 里这个 socket 的 drops 计数一致，并定位到进程 |
| `listen(1)` 且不 accept，持续建连 | accept 队列溢出 294/s；重传率显示 64%，但会注明几乎全是 SYN 重传，即建连失败，而不是数据丢包 |
| netem 丢包 3% | TCP 重传率 2.95% |
| lo 上 tbf 限速 1mbit + UDP 洪泛 | tbf 整形丢包 1809.8 pkt/s，并给出配置的速率 |
| lo 上 netem 5% 丢包 + 20ms 延迟 | 报出 netem 及其参数“delay 20ms loss 5%”，没有流量时也会告警 |
| iptables DROP 规则 + UDP 洪泛 | 防火墙丢包 1855.5 pkt/s，列出具体规则 |
| `nf_conntrack_max=256` + 大量新 UDP 流 | conntrack 表 100% 满，drop 计数在增长 |

### 中断集中和 CPU 降频（`cpu_irq`）

之前只能从 `mpstat` 看到某个核的 `%soft` 很高，但不知道是哪类中断、为什么集中。`cpu_irq` 间隔 duration 秒读两次 `/proc/interrupts`、`/proc/softirqs` 和 `/proc/stat`，只读文件，不需要 eBPF。

- **[warn] 单核被中断占满**：某个核超过 50% 的时间在处理硬中断或软中断，列出这个核上主要是哪几类软中断。
- **[warn] 某类软中断集中**：NET_RX、NET_TX 或 BLOCK 每秒超过 1000 次，且 70% 以上落在同一个核上（这个核已被中断占满时放宽到 50%）。NET_RX 会附上可能原因：网卡只有一个接收队列且没开 RPS、多队列网卡的中断都绑在同一个核上、RPS 掩码只指向一个核（包括 lo）、irqbalance 没运行。中断很少的网卡不列为原因。
- **硬件中断**：列出最忙的中断、在各核上的分布和 `smp_affinity_list`。定时器和核间中断（IPI）本来就是每个核各自处理的，不参与判断。
- **CPU 频率**：每个核的当前频率、最大频率、频率上限、governor；忙碌的核运行在最大频率 70% 以下、`scaling_max_freq` 被压低、使用 powersave governor、温度降频计数、温度超过 90°C 时给出信号。虚拟机里通常没有 cpufreq，这时会说明“要到宿主机上看”，而不是报一切正常。

`watch` 也加了对应的规则 `cpu_irq_hot`：任一核的中断时间 ≥ 50% 持续 5 秒就触发。整机平均的 CPU 利用率看不出这种情况，比如 4 核机器上一个核被占满，平均值只有 25%。

实测（arm64 虚拟机，把 lo 的 `rps_cpus` 设为 1，4 对本机 UDP 收发进程）：

| 场景 | 结果 |
| --- | --- |
| 无故障 | 没有 warn，只有一条 info：enp0s8 只有一个接收队列、没开 RPS |
| lo RPS 指向 CPU0 + UDP 洪泛 | CPU0 软中断 99%；NET_RX 每秒 7.4 万次，69% 在 CPU0；原因指向 lo 的 rps_cpus=1，没有误把 enp0s8 列进去 |
| `watch -no-diagnose` | 开始压测后 1 秒内触发 `cpu_irq_hot`（99%） |
| CPU 频率 | 虚拟机里没有 cpufreq，按预期给出说明；降频的判断用模拟数据的单元测试覆盖 |
| LLM 端到端（eval 场景 `softirq-hotspot`） | 第一次 0/1：模型看到 CPU0 `%soft` 99% 就下结论，没调用 `cpu_irq`，建议“为 lo 启用 RPS”（其实已经启用，只是掩码只指向 CPU0）。在 prompt 里加了“单核 %soft 高时先用 `cpu_irq` 确认，RPS/亲和性建议以实际配置为准”后，2/2 通过，判分都是 10 分：都在第 2 轮调用了 `cpu_irq`，指出 lo 的 rps_cpus=1，并给出扩大掩码的修复，3 轮、约 5 万 token |

### 按对端看 RTT 和重传（`tcp_conn`）

之前测不出网络延迟：模型只能靠读到 netem 配置来推断。`tcp_conn` 间隔 duration 秒采两次 `ss -tinop`，按四元组匹配同一个连接，再按对端汇总。出站连接按“地址:端口”分组，入站连接按“地址 -> 本机监听端口”分组。不需要 eBPF。

- **RTT**：只统计窗口内有活动的连接，空闲连接的 srtt 是很久以前的值。拿 srtt 和 minrtt（连接见过的最低 RTT，即路径的基线延迟）对比：
  - 两者接近、数值高：物理距离造成的，属于正常；
  - srtt 远高于 minrtt：在排队（拥塞、bufferbloat），或者对端 ACK 慢。对于小报文的请求/响应流量，延迟 ACK 也会把 srtt 抬高，所以这一条只作提示；
  - 回环 RTT ≥ 1 ms 直接告警，并按 srtt 和 minrtt 的关系区分是固定延迟（netem）还是排队（tbf/htb 限速）。
- **重传**：只算窗口内的增量，不用开机以来的累计值。按对端算重传率，≥ 1% 告警；用 DSACK 判断有多少是误重传（原包其实到了），比例高说明是乱序而不是丢包。
- **RTO**：列出此刻正在重传定时器里退避的连接（`backoff`、`timer:(on,…)`），通常说明对端不响应或包被黑洞。
- 同一条回环连接在两端各出现一次，这里只保留客户端一侧；可以用 pid 只看某个进程的连接。

实测（虚拟机，采样 5 秒）：

| 场景 | 结论 |
| --- | --- |
| 基线（只有 ssh） | `[ok]` |
| lo 上 netem 20ms + 3% 丢包，大流量传输 | 重传 3.6%（21/582），回环 RTT 41.8 ms 告警，并定位到进程 |
| 连接建立后用 iptables 把对端黑洞 | 1 个连接处于 RTO（backoff 5，rto 6.4 秒） |
| lo 上 tbf 50mbit，大流量传输 | 回环 RTT 41.8 ms，而 minrtt 只有 0.04 ms：判断为排队，不是固定延迟 |
| 只给发往 19100 端口的包加 30ms（prio + u32 + netem） | 19100 的 RTT 30.9 ms，19200 是 0.10 ms，一眼能看出是哪个服务的问题 |

### 丢包原因追踪（`drop_reasons`）

`net_drops` 靠计数器，总有覆盖不到的丢包路径，比如 ARP 解析失败、rp_filter，或者只能看到笼统的 IP discards。`drop_reasons` 用 bpftrace 挂在 `skb:kfree_skb` tracepoint 上：内核每把一个包当作丢包释放，就记一次。

- **按什么统计**：丢包原因（内核 5.17 以后的 `skb_drop_reason`）× 丢包的内核函数 × 协议，在内核里聚合，开销很小。
- **原因编号转名字**：从 tracefs 的 format 文件读取，所以不同内核版本新增的原因也能显示名字。工具内置了约 90 种原因的解释，并标出哪些在少量时属于正常现象（NO_SOCKET、OTHERHOST、TCP_OLD_DATA 等）。这些原因速率不高时不告警，避免模型被背景噪声带偏。
- **兼容性**：
  - bpftrace 0.14（Ubuntu 22.04 自带）解析不了 tracepoint 里的 enum 字段，会报 "incomplete type"。遇到这个错误时，工具在脚本前声明这个 enum 后自动重试。新版 bpftrace 不会触发重试。
  - 5.17 以前的内核没有原因字段，只按丢包的内核函数统计，报告里会注明。

实测（虚拟机，内核 6.8，每个场景采样 5 秒）：

| 场景 | `drop_reasons` 的结论 |
| --- | --- |
| 空闲基线 | `[ok]`，只有 2 个 unix socket 的 NOT_SPECIFIED |
| UDP 接收缓冲溢出 | SOCKET_RCVBUFF 2366/s，位置 `__udp_queue_rcv_skb` |
| iptables DROP + 大量发往未监听端口的 UDP | NETFILTER_DROP 19/s（`nft_do_chain`）告警；NO_SOCKET 980/s 标为“通常无害但速率偏高” |
| 往同网段一个不存在的地址发 UDP（ARP 不通） | NEIGH_FAILED 44/s + NEIGH_QUEUEFULL 26/s。对照：同一时间 `net_drops` 显示 `[ok]`，计数器完全看不到 |

### TCP 连接状态分析（`tcp_stats`）

`tcp_stats` 在 sar 采样窗口的前后各读一次 `/proc/net/tcp` 和 `tcp6`（不需要 root，也不依赖 `ss` 的输出格式），统计每种状态的连接数，并重点分析两种状态：

**TIME_WAIT**：主动关闭的一方会保留 60 秒。数量多本身不是问题，只在以下情况告警：

- **端口耗尽**：作为客户端时，按目的地址汇总 TIME_WAIT，和 `ip_local_port_range` 的大小比较。同一个目的地占到端口范围的 50% 以上时告警，因为 connect() 会失败，报 “Cannot assign requested address”。结合 `tcp_tw_reuse` 给出建议，并区分 2（只对 loopback 生效，新内核的默认值）和 1（全局生效）。
- **接近 `tcp_max_tw_buckets`**，或 TCPTimeWaitOverflow 在增长：多出来的 TIME_WAIT 会被直接销毁。
- **短连接速率**：用 TcpExt.TW 估算每秒有多少连接走完 TIME_WAIT，过高时建议连接池或 keep-alive。
- 作为服务端时（本机先关闭），按本地端口汇总。

**CLOSE_WAIT**：对端已经关闭，本机应用没有调用 close()，几乎都是应用的 bug：

- 通过扫描 `/proc/*/fd`，按进程和端口汇总（看其他用户的进程需要 root）。
- 两次快照对比，分别统计整个窗口都存在的数量（卡住了）和窗口内新增的数量（在泄漏）；还会标出接收队列里仍有未读数据的连接。
- 告警里提示用 `process_info` 看 fd 是否接近上限，用 `offcpu_profile` 看线程卡在哪里。

**其他状态**：SYN_SENT 堆积（对端不响应，列出目的地址）、SYN_RECV 半连接过多、FIN_WAIT2 过多、等待对端确认 FIN 的连接过多。

实测（虚拟机，loopback）：

| 场景 | 结论 |
| --- | --- |
| 服务端 accept 后从不 close，客户端持续建连再关闭 | 定位到 `python3(pid …)` 在 :19095 上有 193 个 CLOSE_WAIT，其中 97 个整个窗口都在，窗口内新增 96 个，全部有未读数据 |
| `ip_local_port_range` 临时改成 1000 个端口，持续建短连接 | 到 127.0.0.1:19096 的 TIME_WAIT 占了端口范围的 71%；同时注明 loopback 上 `tcp_tw_reuse=2` 生效，所以实际没有出现 connect 失败（客户端 992 次连接 0 失败），和告警的说法一致 |

### TCP 缓冲区与窗口参数检查（`tcp_tuning`）

单条 TCP 连接的吞吐上限约等于“有效窗口 ÷ RTT”。要跑满一条链路，窗口至少要等于带宽时延积（BDP = 带宽 × RTT）。所以参数合不合理不能只看数值，要结合链路速率和实际 RTT 判断。`tcp_tuning` 的做法：

| 检查项 | 判断方法 |
| --- | --- |
| `tcp_window_scaling` | 为 0 时所有窗口上限是 64 KB（10 ms RTT 下单连接只有 52 Mbit/s），直接告警 |
| `tcp_moderate_rcvbuf` | 为 0 时接收缓冲不会自动增长，停在 `tcp_rmem` 的默认值 |
| `tcp_rmem` / `tcp_wmem` | 检查 min ≤ default ≤ max；用 max（接收方向再扣掉 `tcp_adv_win_scale` 那部分开销）算出在 1/10/50/100 ms RTT 下的单连接吞吐上限。用实际连接的 p90 RTT 算出的上限低于网卡速率一半时告警，并给出 BDP 和建议值 |
| `net.core.rmem_max/wmem_max` | **只限制应用自己用 setsockopt 设置的 SO_RCVBUF/SO_SNDBUF 和 UDP**，不限制 TCP 自动调优（那是 `tcp_rmem`/`tcp_wmem` 的 max）。比 `tcp_rmem` max 小时给提示：应用自己设置缓冲反而会关掉自动调优、拿到更小的窗口；有 UDP 缓冲区丢包时告警 |
| `net.core.rmem_default/wmem_default` | 非 TCP socket（UDP）的默认缓冲，列出供参考 |
| `tcp_mem` | 和 `/proc/net/sockstat` 里 TCP 实际占用的内存对比，超过 pressure 阈值时内核会收缩所有连接的缓冲区 |
| 其他 | `tcp_sack`、`tcp_timestamps` 关闭时告警；列出拥塞控制算法和 `tcp_slow_start_after_idle` |

**实际连接上的证据**（`ss -tinmp`，即 `ss -itmnp`）：

先检查**没有协商窗口缩放的连接**：对端或中间设备（NAT、防火墙、负载均衡）不支持时，不管 `tcp_rmem` 设多大，窗口都是 64 KB。按这些连接自己的 RTT 算吞吐上限，低于链路速率才告警，否则只提示。

然后判断每条连接**被哪个缓冲卡住**，能区分三种瓶颈，结果按进程汇总：

| # | 瓶颈 | 本机角色 | 判断依据 | 该调哪里 |
| --- | --- | --- | --- | --- |
| 1 | 对端接收窗口不够 | 发送方 | `rwnd_limited` 占发送时间（`busy`）≥ 10% | 接收方：它的 `tcp_rmem` max 或 SO_RCVBUF、窗口缩放，或者接收方应用读得慢 |
| 2 | 本机发送缓冲不够 | 发送方 | 内核计的 `sndbuf_limited` ≥ 10%，**或者** skmem 显示发送缓冲已满（w ≥ 90% tb）且比拥塞窗口小（tb < cwnd × mss） | 本机的 `tcp_wmem` max；缓冲被固定在很小的值时，多半是应用设置了 SO_SNDBUF（受 `net.core.wmem_max` 限制） |
| 3 | 本机接收缓冲满了 | 接收方 | Recv-Q > 0 且 skmem 的 r ≥ 75% rb | 见下面按 rb 区分的三种原因 |

细节：

- **第 2 种为什么不只看内核计时**：实测发现，应用用 SO_SNDBUF 设了小缓冲时，内核不计 sndbuf_limited，反而标成 app_limited，所以加了 skmem 判断。
- **第 3 种为什么阈值是 75%**：缓冲区只有一部分会通告成窗口，另一部分是开销。实测应用把 SO_RCVBUF 设小时，r 只到 rb 的 81%，发送方就已经卡住了。rwnd_limited 只记在发送方，所以诊断接收方这台机器时只能看 skmem。按 rb 的位置区分原因：
  - rb 低于 `tcp_rmem` 默认值：应用自己设了 SO_RCVBUF，固定了大小，也关掉了自动调优（上限是 2 × `net.core.rmem_max`）；
  - rb 已经长到 `tcp_rmem` max：应用读得比数据到得慢，或者 max 小于带宽时延积；
  - 介于两者之间：自动调优还开着，但应用读得慢，而自动调优只会跟着应用的读取速度增大缓冲。

**局限**：

- **第 2、3 种是单次快照**：判断的是采样那一刻缓冲满不满，传输断断续续时可能正好错过。第 1 种和内核的 sndbuf_limited 是连接建立以来的累计时间比例，不受影响。
- **不判断“网络本身是瓶颈”**：拥塞窗口受限（丢包、带宽不够）要看 `net_drops` 的重传率和 `tcp_retrans`；`tcp_tuning` 只拿 cwnd 和发送缓冲做比较。
- **不根据 `app_limited` 下结论**：它本来表示发送方应用自己没有数据可发，但实测发现发送缓冲被设小时内核也会这样标，容易误导。
- **只读 ss 的输出**：这些计时需要内核 4.9 以上、iproute2 4.15 以上；查看其他用户的进程需要 root，没有权限时显示为 “unknown process”。

实测（虚拟机）：

| 场景 | 结论 |
| --- | --- |
| 虚拟机默认配置 | 发现 VirtualBox NAT 不协商窗口缩放：5 条远端连接的窗口都只有 64 KB，在 p90 RTT 2.3 ms 下上限 231 Mbit/s，低于 1 Gbit 网卡；同时指出 `rmem_max` 只有 208 KB，而开机以来 UDP 因缓冲区满丢了 900 多万个包 |
| 接收端 SO_RCVBUF 很小且读得慢 | 发送端 100% 的时间处于 rwnd_limited，指出瓶颈在接收方 |
| 接收端 SO_RCVBUF=8 KB 且读得慢 / 不设缓冲但读得很慢 | 两个接收进程都被找到：前者判断为“应用设置了 SO_RCVBUF，大小被固定在 16 KB”，后者判断为“自动调优还开着，应用读得慢”；发送端同时显示 100% rwnd_limited，两边对得上 |
| 发送端 SO_SNDBUF=16 KB，lo 上 10 ms 延迟 | 内核没有计 sndbuf_limited，靠 skmem 判断出“发送缓冲 32 KB 已满，拥塞窗口能装 639 KB” |


### bcc 与新内核的兼容性

发行版自带的 bcc 在运行时才把 C 代码编译成 BPF 程序，内核一升级就容易出问题。比如 Ubuntu 22.04 的 bcc 0.18 搭配 6.8 HWE 内核时：`runqlat` 和 `biolatency` 会编译失败（`task_struct->state` 改名为 `__state`，`request->rq_disk` 被删除），`offcputime` 挂不上 kprobe（`finish_task_switch` 变成了 `finish_task_switch.isra.0`）。

所以 `runqlat`、`biolatency`、`offcpu_profile` 在 bcc 失败时会自动改用 bpftrace 实现，并在输出开头注明 bcc 的失败原因，模型能知道数据来自哪个后端。几点说明：

- **只用稳定接口**：bpftrace 脚本只依赖 sched/block tracepoint 和通配 kprobe，不需要内核头文件。
- **避开 BEGIN/END 探针**：Ubuntu 22.04 的 bpftrace 0.14 用不了这两个探针（报错 `END_trigger`），脚本里没有用到。
- **runqlat 的 pid 过滤**：bpftrace 版不支持按 pid 过滤，输出的是全系统直方图，结果里会注明。

`perfdiag tools run runqlat '{"duration":3}'` 可以检查当前机器实际用的是哪个后端。

### 安全模型

- 模型只能选择**工具名**和三个**有界整数**参数（`pid`、`duration`、`top_n`）。未知字段、越界值、不存在的 PID 都会被拒绝，命令不会执行。
- 命令行是代码里写死的 argv，直接 `exec`，不经过 shell。bpftrace 脚本也是固定模板，只插入校验过的整数。
- 每个命令都有硬超时（采样窗口加 30 秒）。需要 Ctrl-C 才输出汇总的工具（tcpretrans）到时发送 SIGINT。
- 输出在内存里最多保留 4 MB，回传给模型前按行截断（保留头尾，标注省略量）。folded 栈先在本地聚合，不把原始栈发给模型。
- `process_info` 不读 `/proc/<pid>/cmdline`，避免把命令行参数里的密钥发给模型。其余工具输出（主机名、进程名、IP:端口）**会**发送到 Claude API，在敏感环境使用前请评估。
- eBPF 工具本身有开销（尤其是全系统的 `offcpu_profile` 和 `syscall_count`），system prompt 要求模型优先指定 pid、选择短窗口。

## 评测：故障注入场景

诊断准确度要靠可复现的故障场景做回归（见 PT1 的“风险”一节）。`perfdiag eval` 在本机依次注入故障、运行诊断，然后给报告打分。改了 prompt 或工具之后跑一遍，就能看出有没有让别的场景变差。

```bash
# 在一次性 Linux 虚拟机上以 root 运行；会修改 tc、iptables、sysctl 并制造负载，结束后恢复
sudo -E ./perfdiag eval -list                        # 列出场景
sudo -E ./perfdiag eval -yes -max-turns 8 -max-duration 5 -o eval-base
sudo -E ./perfdiag eval -yes -run 'udp|tcp' -repeat 3 # 只跑部分场景，每个跑 3 次看通过率
sudo -E ./perfdiag eval -yes -baseline eval-base/results.json   # 和上一次对比，有回归时退出码非 0
```

**内置 17 个场景**（编进了二进制，拷一个文件到虚拟机就能跑）：

- **CPU**：CPU 饱和、cgroup CPU 限流、软中断集中在单核（lo 的 RPS 掩码）；
- **内存**：cgroup 内存回收（`MemoryHigh`）；
- **磁盘**：IO 饱和；
- **应用**：锁竞争、CLOSE_WAIT 泄漏；
- **网络**：
  - 丢包：UDP 接收缓冲溢出、偶发 UDP 突发丢包、accept 队列溢出、netem 丢包延迟、iptables 随机丢 SYN、conntrack 表满、ARP 不可达；
  - 吞吐和延迟：TCP 参数配置错误、单个服务端口延迟；
- **无故障基线**：检查误报。

**怎么打分**：三项都满足才算通过。

1. **关键词**：每个场景写了几行 `expect`，每行是一组用 `|` 分隔的关键词（不区分大小写，可以是正则），报告里必须各命中一个。例如 conntrack 表满要同时提到“conntrack”和“表满”或 “nf_conntrack_max”。
2. **期望工具**：有些场景要求调用了某个工具，例如 ARP 不可达要调用 `drop_reasons` 或 `net_drops`。
3. **模型判分**：把注入的真实根因和报告一起交给模型，按 0～10 分打分，≥ 7 分算通过。评分标准写在 `internal/eval/run.go` 里。可以用 `-no-judge` 关掉，或用 `-judge-model` 换一个判分模型。

**输出**：`-o` 目录下有每个场景的完整诊断报告、setup 日志、`results.json`，以及 `summary.md`（通过率、平均判分、耗时、tokens，和基线对比时标出回归和改进）。

**加场景**：在 `internal/eval/scenarios/` 下新建一个 `.sh` 文件。头部用 `# key: value` 写问题描述、根因、`expect`、`tools`、`pid`（pgrep 模式）、`requires`、`warmup`，正文定义 `setup()`（启动故障并保持运行，结束时整个进程组会被杀掉）和 `teardown()`（恢复系统改动，无论成功、失败还是 Ctrl-C 都会执行）。问题描述里可以用 `{pid}` 或 `{函数名}` 占位，运行时替换成 PID 或脚本里同名函数的输出。也可以用 `-scenarios 目录` 从磁盘读取场景，不用重新编译。

**第一轮结果**（2026-12-05，arm64 虚拟机，6.8 内核，gpt-5 诊断兼判分，`-max-turns 8 -max-duration 5`）：**通过 13 / 16**，用时 29 分钟，共 75 万 token（平均每个场景 4.7 万）。13 个通过的场景里，12 个判分 10 分，slow-peer 9 分。

3 个失败（arp-unreachable 1 分、healthy 1 分、lock-contention 2 分）的原因相同：**前一个场景的痕迹误导了模型**。dmesg 里残留的 “nf_conntrack: table full”、开机以来的累计计数、CPU 场景刚结束时还没降下来的 PSI avg60，被模型当成了当前问题。例如 arp-unreachable 场景里，`drop_reasons` 当下给出的是 NEIGH_FAILED，模型却把根因判成了几分钟前的 conntrack 表满。这个场景的关键词其实都命中了（报告在“排除项”里提到了 ARP），是判分模型把它判成了错误，这也说明只看关键词是不够的。

据此做了两类修复：

- **评测隔离**：每个场景的 `kernel_log` 只显示该场景开始之后的内核日志（只是过滤显示，不清空 dmesg）；场景之间等到 PSI avg60 < 10% 且 load1 < 核数/2 再开始；healthy 场景第一个跑。
- **prompt**：按“是否正在发生”给证据排序。窗口内的速率、当前占用和实时追踪说明现在的情况；累计值、PSI avg60、历史日志只能作为线索。当前证据里有和现象吻合的原因时，以它为根因。

**修复后验证**：3 个场景各跑 2 次，**6 / 6 通过**，对比基线全部标为改进。判分分别是 healthy 10、9，arp-unreachable 8、9，lock-contention 8、8；共 28 万 token，13 分钟。lock-contention 的扣分点仍然是没能指出“持锁时 sleep”，原因是 eBPF 只能看到 C 层的栈。

验证过程中曾遇到 OpenAI 额度用完（HTTP 429），评测框架因此也做了改进：诊断在调用第一个工具之前就失败的，记为 error（环境或 API 问题），不算失败、不算回归；连续 2 次出现时中止整个评测。

`scenarios/inject.sh` 还保留着，用来手动注入故障、自己观察诊断过程。

### 实测结果

测试环境：VirtualBox 虚拟机，Ubuntu 22.04，6.8 HWE 内核，4 核 / 4GB 内存，bcc 0.18，bpftrace 0.14；模型为 OpenAI `gpt-5`；`-max-turns 8 -max-duration 5`。

| 场景 | 给模型的描述 | 轮次 / 工具调用 | 耗时 | 用到的 eBPF 工具 | 结论 |
| --- | --- | --- | --- | --- | --- |
| CPU 饱和（stress-ng 8 个进程压 4 核） | API 服务 P99 从 20ms 涨到 500ms | 3 / 11 | 1m02s | `cpu_profile` | 正确，定位到 stress-ng 和热点函数 |
| IO 延迟（fio 4k 随机写） | 数据库写入延迟升高，偶尔超时 | 3 / 10 | 1m30s | `biolatency`（bcc 失败后切到 bpftrace） | 正确，定位到 fio 的 PID，并指出平均值掩盖了尾延迟 |
| 体检（后台有 stress-ng --vm） | 无 | 2 / 9 | 1m05s | 无（分诊已能说明问题） | 正确，指出 CPU 饱和，并提示没有 swap 的风险 |
| 网络丢包（lo 上 netem 5% 丢包 + 20ms 延迟） | 服务间调用偶尔很慢，有时超时 | 3 / 10 | 1m35s | `tcp_retrans` | 正确，定位到 127.0.0.1:18080 上的重传 |
| cgroup 限流（systemd CPUQuota=50%，带 `-pid`） | 这个服务响应很慢，但是机器整体 CPU 并不忙 | 3 / 10 | 1m16s | 无（用 `process_info` 查 cgroup） | 正确，置信度高：`nr_throttled` 349/349，整机 idle 87% |
| 无故障基线（空闲机器） | 无（体检模式） | 2 / 9 | 1m28s | 无 | 没有误报：总评“健康”，只给了两条 [提示] |
| UDP 接收溢出（接收端 SO_RCVBUF 4K，发送端每秒约 5000 个包） | 日志采集服务偶尔丢日志，应用没有报错 | 2 / 10 | 40s | 无（分诊阶段的 `net_drops` 已能定位） | 正确，置信度高：RcvbufErrors 4102/s，约 90% 的报文被丢，排除了网卡、backlog 和资源瓶颈 |
| 网络丢包复测（同上，有了 qdisc 分析之后） | 服务间调用偶尔很慢，有时超时 | 2 / 10 | 37s | 无（分诊阶段的 `net_drops` 已能定位） | 正确，置信度高：首条证据就是 `net_drops` 报出的 lo 上 netem 及其参数 |
| 防火墙随机丢 SYN（iptables statistic 30% 丢弃 tcp/18080 的 SYN） | 调用本机 HTTP 服务偶尔要 1 秒以上才能连上 | 3 / 11 | 1m01s | `tcp_retrans` | 正确，置信度高：引用了具体的 iptables 规则，并用 SYN 重传和 1 秒的首次 RTO 解释了现象 |
| 偶发 UDP 丢包（每 14～15 秒突发一批，其余时间正常） | 日志采集服务偶尔会丢一批日志，应用没有报错 | 2 / 10 | 1m47s | 无（模型自己把 `net_drops` 的窗口设成 60 秒） | 正确，置信度高：时间线显示 60 秒内 4 次突发、每次约 2988 个包，指出周期约 14～15 秒，并定位到进程。对照：同一场景下 5 秒窗口显示 `[ok]`，漏掉了 |
| TCP 参数配置错误（关闭窗口缩放和接收缓冲自动调优，`tcp_rmem` max 改成 256 KB，lo 上 10 ms 延迟） | 本机服务之间传大文件很慢，吞吐只有几 MB/s，机器很空闲 | 3 / 11 | 1m08s | 无（第 2 轮主动调用 `tcp_tuning`） | 正确，置信度高：算出 64 KB / 10 ms ≈ 6.5 MB/s，和现象吻合；引用了 rwnd_limited 的连接和 lo 上的 netem |
| `perfdiag watch` 触发（同一个偶发 UDP 丢包场景，watch 启动 20 秒后才开始突发） | 日志采集服务偶尔会丢一批日志，应用没有报错（作为 watch 的现象描述） | 3 / 11 | 2m03s（从触发算起） | 无 | 正确，置信度高：突发后 1 秒内由 `drop_udp` 规则触发；模型引用触发前时间线里 2987/s 的突发，又主动用 30 秒窗口的 `net_drops` 定位到 8 KB RCVBUF 的套接字和进程。诊断期间的 8 次后续突发只打印、没有重复诊断。`-no-diagnose` 对照：3 次突发各写一个事件文件，时间和发送端日志一致 |
| 下一跳不可达（往同网段不存在的地址发 UDP syslog，ARP 无应答） | 这台机器往 10.0.2.250 的 syslog（UDP 514）发日志，对方说一条都没收到，应用没报错 | 3 / 9 | 2m21s | `drop_reasons`（第 2 轮主动调用） | 正确，置信度高：引用 NEIGH_FAILED 44/s 和 NEIGH_QUEUEFULL 21/s，判断丢在 ARP 解析阶段；旁证是 UDP 发送 93/s 而网卡只发出 4.4 pkt/s。`net_drops` 在这个场景下显示 `[ok]` |
| 单个服务延迟（只给发往 127.0.0.1:19100 的包加 30ms，19200 正常） | 网关调用订单服务（127.0.0.1:19100）每次都慢几十毫秒，调用户服务（127.0.0.1:19200）很快，两个服务都在这台机器上，CPU 很空闲 | 2 / 11 | 1m12s | 无（分诊阶段就调用了 `tcp_conn`） | 正确，置信度高：引用 `tcp_conn` 的 19100 RTT 30.8 ms 对比 19200 的 0.09 ms，再结合 `net_drops` 列出的 lo 上 prio 1:3 netem 30ms，指出 u32 过滤器只把 19100 的流量分到了带延迟的队列；还解释了单向延迟所以 RTT 约 30ms 而不是 60ms |
| 锁竞争（Python 16 个线程抢一把锁，持锁时 sleep） | Python 服务请求延迟很高，但 CPU 使用率很低 | 4 / 14 | 1m57s | `offcpu_profile`、`syscall_count`、`runqlat` | 方向正确，置信度中：off-CPU 栈显示阻塞在 Python 锁和 futex 上，但没有点明“持锁时 sleep”这个直接原因 |

**已知局限**：
- **eBPF 只能看到 C 层的栈**：看不到是哪一行 Python 或 Java 代码持有锁，需要 py-spy、async-profiler 这类语言级的 profiler。
- **RTT 只能从已有连接上看**：`tcp_conn` 读的是内核在已有 TCP 连接上测到的 RTT，没有流量的路径测不出来，也不做主动探测（ping、TCP 握手计时）。
- **还没测的场景**：加强版内存压力（需要开 swap）、`syscall-storm`、Claude 后端、`-no-bpf` 模式。

## 开发

```
cmd/perfdiag/        CLI 入口
internal/agent/      tool-use 循环、system prompt（与模型后端无关）
internal/llm/        Provider 接口；anthropicllm/（Claude）、openaillm/（OpenAI 兼容）
internal/tools/      工具目录、参数校验、执行器（超时 / SIGINT / 截断）、folded 栈聚合
internal/report/     Markdown 报告渲染
scenarios/           故障注入脚本
```

- `make test` 在 Mac 上也能跑：工具测试用假 runner 和假 procfs；agent 和两个后端的测试都用本地假的 API 服务器。
- 在 Mac 上验证真实命令可以用 Docker Desktop：`docker run --rm --privileged --pid=host -v $PWD/bin:/b ubuntu:24.04 ...`。bpftrace 在 linuxkit 内核上可用；bcc 需要内核头文件，建议换 Lima / OrbStack 虚拟机或云主机（内核 ≥ 5.8 且开启 BTF）。

## 路线图（PT1 进阶）

- [x] 交互式追问（`-i`）
- [ ] 保存会话，之后恢复（`perfdiag resume <id>`），用于修复前后对比
- [x] qdisc 丢包和配置（netem、tbf 等），已并入 `net_drops`
- [x] eBPF 丢包原因追踪（`drop_reasons`）
- [x] `tcp_conn`：按对端汇总 RTT、重传、RTO 退避
- [x] `cpu_irq`：中断和软中断集中、CPU 降频
- [x] 用故障场景库跑自动回归，给每个场景的报告打分（`perfdiag eval`：关键词 + 期望工具 + 模型判分，支持和基线对比）
- [ ] 动态生成 bpftrace 脚本，并做安全校验（探针白名单、禁止写操作、限制 map 大小）
- [ ] K8s：DaemonSet 部署，按 Pod 名解析 PID 和 cgroup
- [x] 监控模式（`perfdiag watch`）：每秒采样，规则触发时自动诊断
- [ ] 对接 Prometheus：把诊断前一段时间的指标趋势作为上下文
