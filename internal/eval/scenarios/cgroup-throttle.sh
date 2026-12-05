# description: cgroup CPU throttling: systemd CPUQuota=50%, with -pid
# symptom: This service (PID {pid}) responds slowly, but the host's CPU is not busy overall
# root_cause: The process runs in a systemd scope/service with CPUQuota=50% (cpu.max 50000/100000) while needing 2 CPUs, so it is throttled (nr_throttled growing) although the host is mostly idle. The report should name cgroup CPU throttling / the quota.
# expect: throttl|CPUQuota|cpu.max|quota
# pid: stress-ng --cpu 2
# requires: stress-ng systemd-run
# warmup: 8
setup() { systemd-run --quiet --unit=pd-eval-throttle -p CPUQuota=50% stress-ng --cpu 2 --timeout 3600s; sleep infinity; }
teardown() { systemctl stop pd-eval-throttle 2>/dev/null; systemctl reset-failed pd-eval-throttle 2>/dev/null; true; }
