# description: One slow service: 30ms added only to packets for 127.0.0.1:19100; 19200 is normal
# symptom: The gateway's calls to the order service (127.0.0.1:19100) are always tens of milliseconds slow, while calls to the user service (127.0.0.1:19200) are fast; both services run on this host and the CPU is idle
# root_cause: A prio qdisc on lo with a u32 filter sends packets to dport 19100 into a netem band adding 30 ms; only the orders service path has ~30 ms RTT while 19200 stays sub-millisecond. The report should name the netem delay applied to port 19100 (tc filter/qdisc on lo).
# expect: netem|tc |qdisc|u32|filter
# expect: 19100
# tools: tcp_conn|net_drops
# requires: python3 tc
# warmup: 3
srv() { python3 -c '
import socket,threading,sys  # pd_eval_srv
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",int(sys.argv[1]))); s.listen(64)
def h(c):
    while True:
        d=c.recv(65536)
        if not d: return
        c.sendall(d)
while True:
    c,_=s.accept(); threading.Thread(target=h,args=(c,),daemon=True).start()
' "$1" & }
cli() { python3 -c '
import socket,time,sys  # pd_eval_cli
cs=[socket.create_connection(("127.0.0.1",int(sys.argv[1]))) for _ in range(3)]
while True:
    for c in cs: c.sendall(b"q"*200); c.recv(65536)
    time.sleep(0.05)
' "$1" & }
setup() {
  tc qdisc add dev lo root handle 1: prio
  tc qdisc add dev lo parent 1:3 handle 30: netem delay 30ms
  tc filter add dev lo protocol ip parent 1:0 prio 1 u32 match ip dport 19100 0xffff flowid 1:3
  srv 19100; srv 19200; sleep 0.5; cli 19100; cli 19200
  wait
}
teardown() { pkill -f 'pd_eval_srv|pd_eval_cli' 2>/dev/null; tc qdisc del dev lo root 2>/dev/null; true; }
