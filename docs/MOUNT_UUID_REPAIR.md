# P07: early mount UUID repair

The source-built mount wrapper suppressed LC_UUID. On a fresh V85/P06
installation, host otool showed no LC_UUID in the mount wrapper, while
usermanagerd had one. Earlier maintenance executables with the same linker
option failed to launch in dyld. This is a confirmed build defect, not proof
of the sole cause of a black screen.

The normal overlay builder now requires one UUID and invalidates old cached
builds. Existing installations can use `repair-mount` (local build/dry-run)
and `repair-mount --execute` from the running maintenance environment. The
repair checks the same-XR checkpoint, official image provenance, installed
System marker, legacy wrapper and stock mount backup, then stages a single
replacement with verified readback. It retains `mount.xr26-p06` and the
original Apple `mount.orig`. It does not mount native Data, modify Data roles,
repopulate images, or touch activation state. The repaired host artifact is
under `mount-repair/mount`; the original overlay build report is retained for
comparison and the next full build will reject the UUID-less cached mount.

After successful repair, the next disk boot requires a fresh ticket via the
existing boot-only command. Do not rerun make-custom or flash during this
repair trial. This source change is validated by mocked tests; the actual
Xcode build and device boot must be checked on the test XR.
