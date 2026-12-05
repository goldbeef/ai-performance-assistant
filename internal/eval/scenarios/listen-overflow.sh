# description: accept 队列溢出：listen(1) 且从不 accept
# symptom: 新连接经常建立失败或要等 1 秒以上，已有连接正常
# root_cause: A server on 127.0.0.1:19091 listens with backlog 1 and never calls accept(), while a client keeps opening connections; the accept queue overflows (ListenOverflows/ListenDrops, SYN retransmits). The report should name the accept/listen queue overflow on that port.
# expect: ListenOverflows|ListenDrops|accept 队列|全连接队列|listen 队列|监听队列|backlog|accept queue
# expect: 19091
# requires: python3
# warmup: 3
setup() {
  python3 -c '
import socket,time  # pd_eval_listen
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("127.0.0.1",19091)); s.listen(1)
time.sleep(3600)
' &
  sleep 0.5
  python3 -c '
import socket,time  # pd_eval_conn
keep=[]
while True:
    try:
        c=socket.socket(); c.setblocking(False); c.connect_ex(("127.0.0.1",19091)); keep.append(c)
    except OSError: pass
    if len(keep)>300:
        for c in keep: c.close()
        keep=[]
    time.sleep(0.005)
' &
  wait
}
teardown() { pkill -f 'pd_eval_listen|pd_eval_conn' 2>/dev/null; true; }
