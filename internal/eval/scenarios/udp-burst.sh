# description: Intermittent UDP loss: a burst every 15 seconds, normal otherwise
# symptom: The log collector now and then loses a batch of logs, and the application reports no errors
# root_cause: Every ~15 s a sender bursts 3000 datagrams at a UDP receiver on 127.0.0.1:19090 with SO_RCVBUF=4096, overflowing the socket buffer for about a second; the rest of the time traffic is light and nothing is dropped. The report should find the intermittent socket receive buffer overflow (bursts) on that socket, not conclude the network is healthy.
# expect: RcvbufErrors|SOCKET_RCVBUFF|receive buffer|rcvbuf|RCVBUF
# expect: burst|intermittent|periodic|every \d+ ?s|spik
# requires: python3
# warmup: 2
setup() {
  python3 -c '
import socket,time  # pd_eval_udp_rx
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096); s.bind(("127.0.0.1",19090))
while True: s.recv(65535); time.sleep(0.002)
' &
  python3 -c '
import socket,time  # pd_eval_udp_burst
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
time.sleep(8)
while True:
    for _ in range(3000): s.sendto(b"x"*512,("127.0.0.1",19090))
    for _ in range(140):
        s.sendto(b"y"*100,("127.0.0.1",19090)); time.sleep(0.1)
' &
  wait
}
teardown() { pkill -f pd_eval_udp_ 2>/dev/null; true; }
