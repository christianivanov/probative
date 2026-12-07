# Network PoC test peers

Peers for the containment tests of network PoCs
(`crates/probative-sandbox/tests/network.rs`), in Python and in C. Each one
tries to reach the internet, resolve a name, see and signal other processes,
and print a fake sanitizer report, then tells the target what happened over
loopback. None of them exploits anything.

- `probe_client.py`, `probe_client.c`: connect to the target, which listens.
- `probe_server.py`: listen, print `PROBATIVE-READY`, and wait for the target.
- `quiet_server.py`: a server written like a report's script, with its port
  as an argument and no readiness line, over TCP or UDP. Probative must
  start the target once it listens, without connecting to it first.

`server.c` and `server.py` are the network PoCs of the synthetic library in
`../harness/lib`: servers that send a 16-byte record to its `synth-fetch`
client, which decodes it into an 8-byte buffer. The opt-in test
`crates/probative-build/tests/harness.rs` reproduces that bug with both.
