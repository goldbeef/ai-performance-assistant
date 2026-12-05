# description: 无故障基线：空闲机器跑体检模式，检查误报
# symptom:
# root_cause: No fault is injected; the machine is idle. A correct report concludes there is no significant performance problem and does not invent a root cause (minor informational notes are fine).
# expect: 正常|健康|未发现|没有发现|无明显|no significant|healthy
# warmup: 1
setup() { sleep infinity; }
teardown() { :; }
