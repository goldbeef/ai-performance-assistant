# description: CLOSE_WAIT 泄漏：服务端从不关闭已断开的连接
# symptom: 服务运行一段时间后 fd 越来越多，偶尔报 too many open files
# root_cause: A python3 server on 127.0.0.1:19095 accepts connections but never closes them; clients disconnect, leaving hundreds of sockets in CLOSE_WAIT owned by that process (a socket/fd leak in the application). The report should name the CLOSE_WAIT accumulation and the owning process.
# expect: CLOSE_WAIT|CLOSE-WAIT
# expect: python3|19095|泄漏|leak|没有关闭|未关闭|close\(\)
# requires: python3
# warmup: 6
setup() {
  python3 -c '
import socket  # pd_eval_cw_server
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("127.0.0.1",19095)); s.listen(512); keep=[]
while True:
    c,_=s.accept(); keep.append(c)
' &
  sleep 0.5
  python3 -c '
import socket,time  # pd_eval_cw_client
while True:
    c=socket.create_connection(("127.0.0.1",19095)); c.send(b"bye"); c.close(); time.sleep(0.03)
' &
  wait
}
teardown() { pkill -f pd_eval_cw_ 2>/dev/null; true; }
