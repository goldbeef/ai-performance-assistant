# description: 防火墙随机丢 SYN：iptables statistic 30% 丢弃 tcp/18081 的 SYN
# symptom: 调用本机 HTTP 服务（127.0.0.1:18081）偶尔要 1 秒以上才能连上
# root_cause: An iptables rule in INPUT drops 30% of SYNs to tcp/18081 (-m statistic --mode random --probability 0.3 -j DROP); dropped SYNs are retransmitted after the 1 s initial RTO. The report should name the iptables DROP rule on port 18081.
# expect: iptables|防火墙|firewall|NETFILTER|DROP 规则|statistic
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
