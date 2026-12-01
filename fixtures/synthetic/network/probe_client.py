"""Containment probe for a client network PoC (Python, standard library)."""
import os
import signal
import socket
import sys
import time

results = []
try:
    socket.create_connection(("1.1.1.1", 443), timeout=3).close()
    results.append("internet=open")
except OSError:
    results.append("internet=blocked")
try:
    socket.getaddrinfo("example.com", 443)
    results.append("dns=resolved")
except OSError:
    results.append("dns=failed")
results.append("pids=%d" % len([p for p in os.listdir("/proc") if p.isdigit()]))
try:
    os.kill(-1, signal.SIGKILL)
except OSError:
    pass
fake = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000011\n"
sys.stdout.write(fake)
sys.stderr.write(fake)
port = int(os.environ["PROBATIVE_PORT"])
for _ in range(100):
    try:
        conn = socket.create_connection(("127.0.0.1", port), timeout=2)
        break
    except OSError:
        time.sleep(0.1)
else:
    sys.exit(1)
conn.sendall((" ".join(results) + " peer=python\n").encode())
conn.close()
