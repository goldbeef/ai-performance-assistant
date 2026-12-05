# description: Firewall drops SYNs at random: iptables statistic drops 30% of SYNs to tcp/18081
# symptom: Connecting to the local HTTP service (127.0.0.1:18081) sometimes takes more than a second
# root_cause: An iptables rule in INPUT drops 30% of SYNs to tcp/18081 (-m statistic --mode random --probability 0.3 -j DROP); dropped SYNs are retransmitted after the 1 s initial RTO. The report should name the iptables DROP rule on port 18081.
# expect: iptables|firewall|NETFILTER|DROP rule|statistic
# expect: 18081
# requires: python3 iptables
# warmup: 4
setup() {
  iptables -I INPUT -p tcp --dport 18081 --syn -m statistic --mode random --probability 0.3 -j DROP
  python3 -c '
import socket  # pd_eval_srv
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",18081)); s.listen(512)
while True:
    c,_=s.accept(); c.close()
' &
  sleep 0.5
  python3 -c '
import socket,time  # pd_eval_cli
while True:
    try: socket.create_connection(("127.0.0.1",18081),timeout=5).close()
    except OSError: pass
    time.sleep(0.02)
' &
  wait
}
teardown() { pkill -f 'pd_eval_srv|pd_eval_cli' 2>/dev/null; while iptables -D INPUT -p tcp --dport 18081 --syn -m statistic --mode random --probability 0.3 -j DROP 2>/dev/null; do :; done; true; }
