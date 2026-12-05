# description: No-fault baseline: health-check mode on an idle host, checks for false positives
# symptom:
# root_cause: No fault is injected; the machine is idle. A correct report concludes there is no significant performance problem and does not invent a root cause (minor informational notes are fine).
# expect: healthy|no anomal|no significant|no (current |active )?(performance )?(problem|issue)|normal
# warmup: 1
setup() { sleep infinity; }
teardown() { :; }
