"""A server written the way report scripts usually are: it takes its port
from its arguments, never reads PROBATIVE_PORT and never prints
PROBATIVE-READY. It waits a second before it binds, so a target that started
too early would find nothing, and it serves a single client.

    quiet_server.py <port> tcp   accept one connection, send a line, close
    quiet_server.py <port> udp   bind and wait for one datagram
"""
import socket
import sys
import time

port, protocol = int(sys.argv[1]), sys.argv[2]
time.sleep(1)
if protocol == "tcp":
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(1)
    conn, _ = listener.accept()
    conn.sendall(b"peer=quiet-server\n")
    conn.close()
    listener.close()
else:
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", port))
    server.settimeout(20)
    try:
        server.recvfrom(512)
    except socket.timeout:
        pass
