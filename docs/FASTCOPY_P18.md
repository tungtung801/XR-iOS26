# P18 — Fastcopy directory traversal candidate

The stage 3 screenshot from the XR owner reported 189253 visited directories.
The existing tree copier performs a source lstat on every entry, then repeats
that source directory lookup inside its recursive function. P18 passes the
already-obtained source metadata into the recursive call. The final
FASTCOPY_DONE line includes source_dir_stat_reused, the number of duplicate
source directory lookups avoided. On a successful tree of 189253 directories
this would be 189252 avoided lookups, not 189252 fewer total system calls in
all situations. Existing destination directories now get a type check when
mkdir reports EEXIST, so a heavily resumed tree may have little or no net
lookup reduction.

P18 also rejects a non-directory source root and rejects an existing
non-directory destination at the final component of a directory path.
This prevents a straightforward pre-existing destination directory symlink
from being followed. It does not make the tool safe for arbitrary linked
parent paths or concurrent tree mutation. As before, source and destination
must be stable maintenance trees. A readdir error now counts as an explicit
copy failure instead of being mistaken for EOF. Existing regular-file
copyfile flags, metadata setters, symlink copying and resume comparisons
are unchanged; this does not newly verify hashes or change any existing
directory-metadata handling behavior. No activation, kernel or signing
logic changes.

Native macOS tests compile a local executable in a temporary directory and
exercise synthetic files, metadata, resume, and root/nested symlink conflicts.
They do not touch the phone. Run:

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -p test_copy_progress.py -v
```

This is a candidate for the next independently needed maintenance rebuild.
Do not rebuild, flash or deploy it just to obtain a benchmark. The source
lookup count is deterministic; actual APFS copy time improvement will depend
on the device, cache state, filesystem and number of existing directories.
