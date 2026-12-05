# description: Softirqs concentrated on one CPU: lo's RPS mask points only at CPU0, so receive processing for local UDP traffic all lands on CPU0
# symptom: The host's CPUs are not maxed out, but latency and jitter between local services have gone up noticeably
# root_cause: /sys/class/net/lo/queues/rx-0/rps_cpus was set to 1, so receive processing (NET_RX softirq) for all loopback traffic is steered to CPU0. Local UDP senders/receivers (python3, ports 19300-19303) generate ~100k packets/s, so CPU0 spends nearly all its time in softirq while the other CPUs are not saturated by interrupts. The report should identify NET_RX softirq concentrated on CPU0 and point at the RPS mask on lo (rps_cpus) as the cause. RPS is already enabled on lo with a one-CPU mask; a report that recommends "enabling RPS" without noticing the existing mask has only found the symptom.
# expect: softirq|NET_RX|%soft
# expect: CPU ?0|cpu0
# expect: rps
# tools: cpu_irq
# requires: python3
# warmup: 5
ORIG_RPS_FILE=/tmp/pd_eval_rps_orig
setup() {
  [ -f "$ORIG_RPS_FILE" ] || cat /sys/class/net/lo/queues/rx-0/rps_cpus > "$ORIG_RPS_FILE"
  echo 1 > /sys/class/net/lo/queues/rx-0/rps_cpus
  for p in 19300 19301 19302 19303; do
    python3 -c "
import socket  # pd_eval_irq_rx
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,1<<22); s.bind(('127.0.0.1',$p))
while True: s.recv(65535)
" &
    python3 -c "
import socket  # pd_eval_irq_tx
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
while True: s.sendto(b'x'*64,('127.0.0.1',$p))
" &
  done
  wait
}
teardown() {
  pkill -f pd_eval_irq_ 2>/dev/null
  if [ -f "$ORIG_RPS_FILE" ]; then cat "$ORIG_RPS_FILE" > /sys/class/net/lo/queues/rx-0/rps_cpus; rm -f "$ORIG_RPS_FILE"; fi
  true
}
