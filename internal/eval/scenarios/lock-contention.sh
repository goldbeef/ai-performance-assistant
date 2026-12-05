# description: Lock contention: 16 Python threads fight over one lock and sleep while holding it
# symptom: The Python service (PID {pid}) has very high request latency, but its CPU usage is low
# root_cause: 16 Python threads serialise on one threading.Lock and sleep 20ms while holding it, so requests queue on the lock; CPU is idle. The report should identify lock contention (threads blocked on a lock/futex) in that process; naming sleep-while-holding-the-lock is best.
# expect: lock|futex|mutex
# tools: offcpu_profile|syscall_count|process_info
# pid: pd_eval_lockconvoy
# requires: python3
# warmup: 3
setup() {
  exec python3 -c '
import threading, time  # pd_eval_lockconvoy
lock = threading.Lock()
def worker():
    while True:
        with lock:
            time.sleep(0.02)
for _ in range(16):
    threading.Thread(target=worker, daemon=True).start()
time.sleep(3600)
'
}
teardown() { pkill -f pd_eval_lockconvoy 2>/dev/null; true; }
