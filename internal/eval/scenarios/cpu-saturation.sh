# description: CPU 饱和：stress-ng 进程数是核数的 2 倍
# symptom: API 服务 P99 从 20ms 涨到 500ms，机器负载很高
# root_cause: stress-ng runs 2x nproc CPU-bound workers; the CPU is saturated and the run queue exceeds the core count. The report should name CPU saturation and stress-ng as the consumer.
# expect: CPU 饱和|CPU 打满|CPU 被占满|run queue|运行队列|runqlat|saturat
# expect: stress-ng
# requires: stress-ng
# warmup: 5
setup() { exec stress-ng --cpu $(( $(nproc) * 2 )) --timeout 3600s; }
teardown() { pkill -f 'stress-ng --cpu' 2>/dev/null; true; }
