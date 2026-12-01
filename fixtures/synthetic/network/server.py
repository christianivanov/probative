"""Network PoC in Python for the synthetic library's client: a server that
sends a 16-byte record, which the client decodes into an 8-byte buffer."""
import os
import socket

listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", int(os.environ["PROBATIVE_PORT"])))
listener.listen(1)
print("PROBATIVE-READY", flush=True)
conn, _ = listener.accept()
conn.sendall(b"B" * 16)
conn.close()
