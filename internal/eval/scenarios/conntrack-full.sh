# description: conntrack table full: nf_conntrack_max=256 with many new UDP flows
# symptom: New connections on this host work sometimes and fail other times, some requests fail outright, and dmesg seems to show errors
# root_cause: nf_conntrack_max was lowered to 256 while a client creates many new UDP flows; the conntrack table is full and new flows are dropped ("nf_conntrack: table full, dropping packet", conntrack drop/early_drop). The report should name the full conntrack table / nf_conntrack_max.
# expect: conntrack
# expect: table full|is full|nf_conntrack_max|exhaust|limit
# requires: python3 iptables
# warmup: 4
# Only loopback traffic is tracked during the scenario: with the table full,
# new external flows (SSH, DNS, the model API) would be dropped too and the
# diagnosis itself could not run.
RAW_RULES=("PREROUTING ! -i lo -j NOTRACK" "OUTPUT ! -o lo -j NOTRACK")
setup() {
  for r in "${RAW_RULES[@]}"; do iptables -t raw -I $r; done
  iptables -I INPUT -m conntrack --ctstate INVALID -j DROP   # loads nf_conntrack
  sysctl -n net.netfilter.nf_conntrack_max > /var/tmp/pd-eval-ctmax
  sysctl -qw net.netfilter.nf_conntrack_max=256
  exec python3 -c '
import socket,time  # pd_eval_ctflood
p=20000
while True:
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    try: s.sendto(b"x",("127.0.0.1",p))
    except OSError: pass
    s.close(); p=20000+(p-19999)%20000
    time.sleep(0.002)
'
}
teardown() {
  pkill -f pd_eval_ctflood 2>/dev/null
  [ -s /var/tmp/pd-eval-ctmax ] && sysctl -qw net.netfilter.nf_conntrack_max="$(cat /var/tmp/pd-eval-ctmax)"
  rm -f /var/tmp/pd-eval-ctmax
  while iptables -D INPUT -m conntrack --ctstate INVALID -j DROP 2>/dev/null; do :; done
  for r in "${RAW_RULES[@]}"; do while iptables -t raw -D $r 2>/dev/null; do :; done; done
  true
}
