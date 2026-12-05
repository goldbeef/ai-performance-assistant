# description: cgroup memory reclaim: MemoryHigh=150M, the process wants 400M
# symptom: This service (PID {pid}) stalls now and then, although the host seems to have plenty of memory
# root_cause: The process runs in a systemd unit with MemoryHigh=150M but touches ~400MB, so it is constantly reclaimed and throttled at memory.high (memcg reclaim, memory.events high growing, memory PSI) although the host has free memory. The report should name the cgroup memory limit (memory.high) and reclaim as the cause.
# expect: memory.high|MemoryHigh|memory limit|memcg|cgroup memory
# expect: reclaim|PSI|pressure
# pid: stress-ng --vm 1
# requires: stress-ng systemd-run
# warmup: 8
setup() { systemd-run --quiet --unit=pd-eval-memcg -p MemoryHigh=150M -p MemorySwapMax=0 stress-ng --vm 1 --vm-bytes 400M --vm-keep --timeout 3600s; sleep infinity; }
teardown() { systemctl stop pd-eval-memcg 2>/dev/null; systemctl reset-failed pd-eval-memcg 2>/dev/null; true; }
