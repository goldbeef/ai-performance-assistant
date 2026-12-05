# description: UDP receive buffer overflow: receiver has SO_RCVBUF 4K and reads slowly
# symptom: The log collector occasionally loses logs, and the application reports no errors
# root_cause: A UDP receiver on 127.0.0.1:19090 (python3) has SO_RCVBUF=4096 and reads slowly; the sender floods it, so the kernel drops datagrams at the socket (Udp RcvbufErrors / SOCKET_RCVBUFF). The report should name the socket receive buffer overflow and the receiving socket/process.
# expect: RcvbufErrors|SOCKET_RCVBUFF|receive buffer|rcvbuf|RCVBUF
# expect: 19090|python3
# requires: python3
# warmup: 3
setup() {
  python3 -c '
import socket,time  # pd_eval_udp_rx
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096); s.bind(("127.0.0.1",19090))
while True: s.recv(65535); time.sleep(0.002)
' &
  python3 -c '
import socket,time  # pd_eval_udp_tx
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
while True:
    for _ in range(500): s.sendto(b"x"*512,("127.0.0.1",19090))
    time.sleep(0.1)
' &
  wait
}
teardown() { pkill -f pd_eval_udp_ 2>/dev/null; true; }
