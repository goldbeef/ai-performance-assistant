# description: Packet loss: netem on lo with 5% loss + 20ms delay
# symptom: Calls between services are sometimes slow and sometimes time out
# root_cause: A netem qdisc on lo adds 5% packet loss and 20 ms delay; service calls over 127.0.0.1:18080 retransmit. The report should name the netem qdisc (loss/delay) on lo as the cause.
# expect: netem
# expect: loss|retrans
# requires: python3 tc
# warmup: 4
setup() {
  tc qdisc add dev lo root netem loss 5% delay 20ms
  python3 -c '
import socket,threading  # pd_eval_srv
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",18080)); s.listen(64)
def h(c):
    while True:
        d=c.recv(65536)
        if not d: return
        c.sendall(d*20)
while True:
    c,_=s.accept(); threading.Thread(target=h,args=(c,),daemon=True).start()
' &
  sleep 0.5
  python3 -c '
import socket,time  # pd_eval_cli
cs=[socket.create_connection(("127.0.0.1",18080)) for _ in range(4)]
while True:
    for c in cs: c.sendall(b"q"*2000); c.recv(65536)
' &
  wait
}
teardown() { pkill -f 'pd_eval_srv|pd_eval_cli' 2>/dev/null; tc qdisc del dev lo root 2>/dev/null; true; }
