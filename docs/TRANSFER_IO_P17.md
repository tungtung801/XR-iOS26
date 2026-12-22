# P17 — Bounded image transfer I/O

The P16 measurements distinguish image staging, verification and file-tree
copying. P17 improves the host-side staging transport. It does not change the
remote commands, image identities, digest algorithms, mount/layout checks,
resume markers, activation state or device runtime code.

Previously, blocking pipe reads/writes could wait indefinitely before reaching
`wait(timeout=3600)`, and a full stderr pipe could stall SSH. Uploads also moved
every chunk through a Python-managed pipe. P17 passes the positioned regular
source file descriptor directly to SSH, drains stdout and stderr concurrently,
and enforces a 3600-second deadline per stream, including waiting for exit after
pipe EOF. Progress reflects the source file offset consumed by SSH, not bytes
persisted on the phone. Strict readback and the existing size-only mode are
unchanged. A failed transfer retains its partial pathname and is never retried
or promoted automatically. Killing the local process is not proof that remote
work has already stopped; treat an interrupted session as failed and verify
before any separately authorized resume. The one-hour deadline can terminate
an unusually slow but otherwise progressing transfer.

Memory consumed by the output parser is bounded: individual reads up to 1 MiB,
and a retained 64 KiB stderr tail. stderr can be truncated before reporting a
failure. Source image bytes are still hashed incrementally on readback. No
additional firmware or macOS package is required. The subprocess tests use local
children and synthetic files, not SSH to an actual phone.

Run:

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -p test_transfer_io.py -v
PYTHONPATH=src python3 -m unittest discover -s tests -p test_transfer_resume.py -v
PYTHONPATH=src python3 -m unittest discover -s tests -p test_install_timing.py -v
```

No device writes or reboot are necessary for these tests. Do not reinstall to
benchmark P17. The host implementation eliminates an avoidable copy loop, but
actual USB throughput and installation-time improvement remain unmeasured.
