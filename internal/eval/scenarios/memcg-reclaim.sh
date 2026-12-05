# description: cgroup 内存回收：MemoryHigh=150M，进程要 400M
# symptom: 这个服务（PID {pid}）时不时卡顿，机器内存看起来还很充足
# root_cause: The process runs in a systemd unit with MemoryHigh=150M but touches ~400MB, so it is constantly reclaimed and throttled at memory.high (memcg reclaim, memory.events high growing, memory PSI) although the host has free memory. The report should name the cgroup memory limit (memory.high) and reclaim as the cause.
# expect: memory.high|MemoryHigh|内存上限|内存限制|memcg|cgroup 内存
# expect: 回收|reclaim|PSI|压力
# pid: stress-ng --vm 1
# requires: stress-ng systemd-run
# warmup: 8
setup() { systemd-run --quiet --unit=pd-eval-memcg -p MemoryHigh=150M -p MemorySwapMax=0 stress-ng --vm 1 --vm-bytes 400M --vm-keep --timeout 3600s; sleep infinity; }
teardown() { systemctl stop pd-eval-memcg 2>/dev/null; systemctl reset-failed pd-eval-memcg 2>/dev/null; true; }
