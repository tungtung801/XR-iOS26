# P08: XR26-Data root metadata guard

The Keychain-resource mtree specification used a global file default of
uid=0 gid=0 mode=0644 and declared its root as only `. type=dir`. The
root inherited the file permissions, undoing the earlier Data preparation
root-metadata fix. This matches the failure described in VALIDATION.md in
which SpringBoard crashed and UID 501 could not traverse Data. P08 sets the
root explicitly to the official phone OS metadata uid=501 gid=20 mode=0755.

For an existing completed installation, boot the existing maintenance
ramdisk and run `repair-data-root` to compare the experimental Data root
with both the expected and reviewed legacy metadata on a read-only mount.
Run `repair-data-root --execute` only if the known legacy state is confirmed.
It validates the same-device installation checkpoint, expected volume name
and node, and completed Data marker. It updates only the root metadata,
reads it back, and unmounts. Unexpected states are preserved. Native Data,
files inside XR26-Data, roles, system images and activation records are not
modified. After a successful change, use the normal existing disk boot
workflow with a fresh nonce-matched ticket. No firmware rebuild is needed.

This fix addresses a source defect and a previously reported failure mode;
the current phone's metadata and subsequent graphical startup must still
be verified.
