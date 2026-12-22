# P16 — Stage 3 installation timing

This host-only instrumentation measures the existing stage 3 volume population
path. It does not change what is transferred, hashes, validation, commands,
mounts, filesystem checks, resume markers, or kernel/runtime/device source.
No phone connection, rebuild, or reinstall is needed to apply or test P16.

Each completed or failed measured operation emits a line beginning with
`XR26_TIMING ` followed by JSON on stderr. It records monotonic elapsed time,
phase, outcome, and, when applicable, a fixed target volume, the planned source
byte count, and verification mode. It does not include paths, device IDs, key
material or raw exceptions. An interrupted operation is marked interrupted.

- `populate_total`: total wall time of stage 3, including unmeasured overhead.
- `stage_image`: total staging time for one image, including nested upload and verification.
- `verify_existing_image`, `verify_existing_partial`, `upload_stream`,
  `verify_uploaded_image`: subphases of image staging. A resumed or already
  staged image will not emit an upload event unless bytes are actually scheduled
  for upload. The planned byte count is not proof of successful transfer.
  Verification reports its existing SHA-384 or size-only mode; P16 does not
  select or weaken that mode.
- `sync_image`: image attach, mount, copy, unmount, and detach time.
- `fastcopy`: copy operation within sync_image.
- `volume_cleanup`, `unmount_target`, `check_filesystem`: cleanup and filesystem checks.

Do not sum parent and child phases together: they overlap. A fully completed
resume may skip the copy phases entirely. A failed parent can contain successful
child phases. These metrics report timings, not firmware or hardware correctness.
The original successful and failure paths are preserved.

Tests:
```sh
PYTHONPATH=src python3 -m unittest discover -s tests -p test_install_timing.py -v
PYTHONPATH=src python3 -m unittest discover -s tests -p test_transfer_resume.py -v
```

Only if a new installation is independently needed in the future, preserve the
existing terminal transcript (stdout and stderr) and search for `XR26_TIMING`
lines to identify the most expensive stage. Never reinstall simply to generate
a performance report. Do not share raw transcripts publicly. P16 collects new
timings only and claims no measured installation speedup.
