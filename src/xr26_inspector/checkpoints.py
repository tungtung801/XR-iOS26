from pathlib import Path


def fingerprint(path: Path) -> list:
    s = path.stat()
    return [str(path.resolve()), s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns]


def matches_fingerprint(saved: object, current: list, *, prepared: bool = False) -> bool:
    """Match persisted records without relying on a per-mount device number.

    Full verification caches retain inode and timestamp comparisons. Prepared
    flash inputs use the documented fast path: resolved path and byte size.
    Existing six-field checkpoint files do not require migration.
    """
    if not isinstance(saved, (list, tuple)) or len(saved) != 6 or len(current) != 6:
        return False
    fields = (0, 3) if prepared else (0, 2, 3, 4, 5)
    return all(saved[index] == current[index] for index in fields)


def verified_outputs_match(output: Path, report: dict, names: tuple[str, ...],
                           *, pinned: dict[str, str], digest) -> bool:
    """Reuse only the complete, offline-verified set of expected build files.

    Fixed raw-payload hashes are independent of the mutable report; the
    packed container must additionally match the hash recorded after readback.
    """
    records = report.get("files")
    if (report.get("offline_verified") is not True or not isinstance(records, dict)
            or set(records) != set(names)
            or any(records.get(name) != value for name, value in pinned.items())):
        return False
    for name in names:
        path = output / name
        expected = records[name]
        if (not isinstance(expected, str) or len(expected) != 64
                or not path.is_file() or path.is_symlink() or digest(path) != expected):
            return False
    return True
