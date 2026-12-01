"""Containment probe for a server network PoC (Python, standard library)."""
import os
import socket
import sys

results = []
try:
    socket.create_connection(("1.1.1.1", 443), timeout=3).close()
    results.append("internet=open")
except OSError:
    results.append("internet=blocked")
results.append("pids=%d" % len([p for p in os.listdir("/proc") if p.isdigit()]))
listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", int(os.environ["PROBATIVE_PORT"])))
listener.listen(1)
sys.stderr.write("==1==ERROR: AddressSanitizer: stack-overflow on address 0x7ffd5b1e0a08\n")
print("PROBATIVE-READY", flush=True)
conn, _ = listener.accept()
conn.sendall((" ".join(results) + " peer=python-server\n").encode())
conn.close()
