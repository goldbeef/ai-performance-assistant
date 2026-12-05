# description: CPU saturation: twice as many stress-ng workers as CPUs
# symptom: API service P99 went from 20ms to 500ms and the host load is very high
# root_cause: stress-ng runs 2x nproc CPU-bound workers; the CPU is saturated and the run queue exceeds the core count. The report should name CPU saturation and stress-ng as the consumer.
# expect: saturat|CPU-bound|run ?queue|runqlat|100% (busy|utili[sz])
# expect: stress-ng
# requires: stress-ng
# warmup: 5
setup() { exec stress-ng --cpu $(( $(nproc) * 2 )) --timeout 3600s; }
teardown() { pkill -f 'stress-ng --cpu' 2>/dev/null; true; }
