# description: 锁竞争：Python 16 个线程抢一把锁，持锁时 sleep
# symptom: Python 服务（PID {pid}）请求延迟很高，但 CPU 使用率很低
# root_cause: 16 Python threads serialise on one threading.Lock and sleep 20ms while holding it, so requests queue on the lock; CPU is idle. The report should identify lock contention (threads blocked on a lock/futex) in that process; naming sleep-while-holding-the-lock is best.
# expect: 锁|lock|futex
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
