# description: Unreachable next hop: UDP syslog sent to a non-existent address on the local subnet (no ARP reply)
# symptom: This host sends logs to the syslog server {dead_ip} (UDP 514); the other side says it receives nothing, and the application reports no errors
# root_cause: {dead_ip} is on the local subnet but no host answers ARP for it, so every datagram is dropped on this host while waiting for neighbour resolution (NEIGH_FAILED / NEIGH_QUEUEFULL); nothing leaves the NIC. The report should name the failed ARP/neighbour resolution.
# expect: ARP|NEIGH|neighbou?r
# tools: drop_reasons|net_drops
# requires: python3
# warmup: 3
dead_ip() {
  local ifc net
  ifc=$(ip -4 route show default | awk '{print $5; exit}')
  net=$(ip -4 -o addr show dev "$ifc" | awk '{print $4}' | head -1)
  python3 -c "import ipaddress; n=ipaddress.ip_interface('$net').network; print(n.network_address+250)"
}
setup() {
  exec python3 -c '
import socket,time,sys  # pd_eval_neigh
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
while True:
    try: s.sendto(b"log line"*20,(sys.argv[1],514))
    except OSError: pass
    time.sleep(0.01)
' "$(dead_ip)"
}
teardown() { pkill -f pd_eval_neigh 2>/dev/null; true; }
