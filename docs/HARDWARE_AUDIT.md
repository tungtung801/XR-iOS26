# P09 — Read-only installed hardware resource audit

The V85 P01–P08 live run on an Intel macOS host reached Setup Assistant,
touch, wallpaper, USB and disk SSH. Wi-Fi association and cellular registration
were reported by the owner, not full connectivity tests. Normal activation is
blocked in the captured attempt by SIK collection returning 0xe00002d8
(kIOReturnNotReady); securityd separately reported unavailable metadata keys.
The architecture describes a SEP-less experimental system. This audit neither
changes those checks nor claims normal activation is possible.

Run while the existing maintenance ramdisk is running and no internal APFS
volumes are mounted:

```sh
PYTHONPATH=src python3 -m xr26_inspector.hardware_audit \
  --workspace "$HOME/Desktop/XR26-Workspace/build"
```

The default checks path existence and rejects linked paths, not file contents
or functional hardware behavior. It uses the already-completed installation
checkpoint and verifies identity, volume, read-only mount and installation
marker before batched inventory. It reads only XR26-System, never native Data
or activation records, and unmounts even on inventory failure. Reviewed H11
GPU/imaging resources (excluding Pearl) are selected from the existing local
asset manifests. Fixed touch, camera and audio resource locations come from
the V85 deployment source. This does not access Data-side audio preferences,
test sensor hardware, make calls, record audio or open a camera.

The optional `--verify-hashes` verifies manifest entries that contain SHA-256
digests, with a size guard before readback. It takes longer. Fixed paths and
legacy mode-only entries remain presence checks. The output is recorded as
`hardware-audit.json` in the inspector workspace. Do not use it automatically
to overwrite missing or linked files.

Regression tests:

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -p test_hardware_audit.py -v
```

Future installation throughput improvements require profiling image upload,
file-tree synchronization, fsck and other stages separately. This patch batches
the inventory requests but does not change installation or measured copy speed.

## P10–P11: USB transport and hash audit

P10 adds optional private SSH multiplexing. P11 adds batch progress on stderr
and an opt-in batched hash mode:

```sh
PYTHONPATH=src python3 -m xr26_inspector.hardware_audit \
  --workspace "$HOME/Desktop/XR26-Workspace/build" \
  --multiplex --verify-hashes --batch-hashes
```

The batch mode uses a read-only mtree size/type specification per parent
directory within each inventory batch. It isolates size mismatches before
readback, groups compatible files into up to 32 MiB reads (larger individual
files retain the original 256 MiB guard), and checks every SHA-256 on the host.
An unexpected metadata reply aborts; a byte count mismatch fails the complete
readback chunk. It never substitutes a device-side hash or repairs a file.
Omit --batch-hashes for the original individual readbacks, now with progress.
The existing identity, read-only mount and installation-marker checks remain.
