# P12: Native XR camera resource comparison

The December 22 log archive records two H10ISP.mediacapture "capture device
is empty" messages followed by a FigCaptureDevice object and StreamArray
property queries. That is not proof of a working capture stream or a general
ISP failure. The recurring mediasafetynet.pill collision with audiomxd is
also not proof of the cause of either service's exit.

This audit verifies two N841 camera configuration plists in both deployed
model folders, ispane.afpp, and ISP.img4 against the same XR's native
System and Preboot files. It reports equality and plist parse validity, not
camera functionality. It never writes to a device filesystem, modifies
launchd, touches any Data volume, or reads activation or pairing records.
The installation identity, volume labels, read-only mounts, native build
and installed System marker are checked first. Mounted volumes are detached
in reverse order. Reports contain no resource bytes or active Preboot hash.

Run only in maintenance ramdisk mode with no internal volumes mounted:

```sh
PYTHONPATH=src python3 -m xr26_inspector.camera_audit \
  --workspace "$HOME/Desktop/XR26-Workspace/build"
```

The resulting camera-audit.json is saved on the host. If a comparison
differs, do not automatically copy a file or modify a driver: first
investigate source/version differences and whether the deployed file was
intentionally modified.
