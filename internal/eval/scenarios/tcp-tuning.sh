# description: Misconfigured TCP: window scaling and receive autotuning off, tcp_rmem max 256K, 10ms delay on lo
# symptom: Copying large files between local services is very slow, only a few MB/s, and the host is idle
# root_cause: net.ipv4.tcp_window_scaling=0 and tcp_moderate_rcvbuf=0 with tcp_rmem max 256K, plus 10 ms RTT on lo (netem 5ms); the receive window is capped at 64 KB so one connection gets ~64KB/10ms ≈ 6.5 MB/s (rwnd_limited). The report should name window scaling disabled / receive window or buffer limit as the throughput cap.
# expect: window_scaling|wscale|window scal
# expect: 64 ?KB|64K|65535|receive window|rwnd|tcp_rmem
# requires: python3 tc
# warmup: 4
KEYS="net.ipv4.tcp_window_scaling net.ipv4.tcp_moderate_rcvbuf net.ipv4.tcp_rmem"
setup() {
  for k in $KEYS; do echo "$k=$(sysctl -n $k)"; done > /var/tmp/pd-eval-tcp
  sysctl -qw net.ipv4.tcp_moderate_rcvbuf=0 net.ipv4.tcp_rmem="4096 87380 262144" net.ipv4.tcp_window_scaling=0
  tc qdisc add dev lo root netem delay 5ms
  python3 -c '
import socket  # pd_eval_sink
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",19103)); s.listen(4)
c,_=s.accept()
while c.recv(1<<20): pass
' &
  sleep 0.5
  python3 -c '
import socket  # pd_eval_bulk
c=socket.create_connection(("127.0.0.1",19103))
while True: c.sendall(b"x"*65536)
' &
  wait
}
teardown() {
  pkill -f 'pd_eval_sink|pd_eval_bulk' 2>/dev/null
  tc qdisc del dev lo root 2>/dev/null
  if [ -s /var/tmp/pd-eval-tcp ]; then while IFS= read -r kv; do sysctl -qw "$kv"; done < /var/tmp/pd-eval-tcp; fi
  rm -f /var/tmp/pd-eval-tcp; true
}
