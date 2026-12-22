"""Read-only installed hardware resource inventory; no hardware functionality claims."""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shlex
import sys
import time

from . import asset_stage, config, system_deploy
from .role_apply import verify_identity

# Do not inspect security, activation, pairing, or user-data resources.
ROOTS = tuple(p for p in asset_stage.DEFAULT_SUBPATHS if "/Pearl/" not in p)
MAX_ASSETS = 4096
MAX_HASH_BYTES = 256 * 1024**2
MAX_BATCH_BYTES = 32 * 1024**2
SYSTEM_CHECKS = (
    ("touch", "usr/standalone/firmware/FUD/Multitouch.img4", "f"),
    ("camera", "usr/standalone/firmware/FUD/ISP.img4", "f"),
    ("camera", "System/Library/Isp/afpp/n841/ispane.afpp", "f"),
    ("camera", "System/Library/PrivateFrameworks/CMCapture.framework/N841", "d"),
    ("camera", "System/Library/PrivateFrameworks/CMCapture.framework/D79/AVCaptureSession.plist", "f"),
    ("camera", "System/Library/PrivateFrameworks/CMCapture.framework/D79/CameraSetup.plist", "f"),
    ("camera", "usr/lib/xrcam.dylib", "f"),
    ("camera", "usr/libexec/cameracaptured", "f"),
    ("audio", "Library/Audio/Tunings/N841/AU", "d"),
    ("audio", "Library/Audio/Tunings/N841/VAD", "d"),
    ("audio", "Library/Audio/Tunings/N841/VPV7", "d"),
    ("audio", "Library/Audio/Tunings/N841/VPV8", "d"),
    ("audio", "System/Library/Audio/Tunings/N841", "d"),
    ("audio", "System/Library/Audio/Tunings/IRs/N841", "d"),
    ("audio", "System/Library/Audio/Tunings/IRs/N841/n104_XTCIR_default.ir", "f"),
    ("audio", "System/Library/Audio/Tunings/N841/AU/n104-aumx-3dem-appl.aupreset", "f"),
)


def _asset_path(rel: str) -> bool:
    return (bool(re.fullmatch(r"[A-Za-z0-9_./+,-]+", rel))
            and not rel.startswith("/") and
            all(part not in ("", ".", "..") for part in rel.split("/"))
            and PurePosixPath(rel).as_posix() == rel)


def manifest_checks(root: Path) -> list[tuple[str, str, str, str | None, int | None]]:
    checks = [(group, rel, kind, None, None) for group, rel, kind in SYSTEM_CHECKS]
    seen = set()
    for stage in ("h11_stage", "h11_stage_v59"):
        path = root / stage / "manifest.json"
        if stage != "h11_stage" and not path.exists():
            continue
        manifest = config.load(path)
        rows = manifest.get("files")
        if not isinstance(rows, list) or not rows or len(rows) > MAX_ASSETS:
            raise ValueError(f"Invalid staged asset manifest: {stage}")
        for row in rows:
            if not isinstance(row, list) or len(row) not in (2, 3):
                raise ValueError("Invalid asset record")
            rel, size = row[:2]
            digest = row[2] if len(row) == 3 else None
            if digest in ("0644", "0755"):
                digest = None
            if isinstance(digest, str):
                digest = digest.lower()
            if (not isinstance(rel, str) or not _asset_path(rel)
                    or type(size) is not int or size < 0 or
                    (digest is not None and (not isinstance(digest, str) or
                                             not re.fullmatch(r"[0-9a-f]{64}", digest)))):
                raise ValueError("Invalid staged asset path, size or digest")
            # Only use reviewed nonsecurity resource roots.
            if not any(rel == prefix or rel.startswith(prefix + "/") for prefix in ROOTS):
                continue
            if rel in seen:
                raise ValueError(f"Duplicate asset path: {rel}")
            seen.add(rel)
            group = "gpu" if any(x in rel for x in ("AGXMetalA12", "VideoProcessors")) else "imaging"
            checks.append((group, rel, "f", digest, size))
    if not seen or len(seen) > MAX_ASSETS:
        raise ValueError("Invalid number of reviewed hardware assets")
    return checks


@contextmanager
def mounted_system(remote):
    if re.search(r"/dev/disk1s\d+", remote.run("/sbin/mount")):
        raise ValueError("Internal volumes already mounted; stop and inspect")
    system_deploy.ensure_mounted(remote, "/dev/disk1s9", "/mnt9", readonly=True)
    try:
        mounts = [(src, flags) for src, target, flags in
                  system_deploy.parse_mounts(remote.run("/sbin/mount")) if target == "/mnt9"]
        if len(mounts) != 1 or mounts[0][0] != "/dev/disk1s9" or not ({"ro", "read-only"} & mounts[0][1]):
            raise ValueError("Unexpected XR26-System mount state")
        yield
    finally:
        remote.run("/usr/local/bin/xr26_fastcopy --umount /mnt9", timeout=120)


def _matching_sizes(remote, parent, entries):
    """Compare only reviewed direct-child paths with a read-only mtree spec.

    A mismatch is isolated by splitting the group. Unexpected output is an
    error, never permission to read a file of an unverified size.
    """
    spec = ". type=dir\n" + "".join(
        f"  {PurePosixPath(rel).name} type=file size={size}\n"
        for _, rel, _, _, size in entries
    ) + "..\n"
    command = (f'/usr/sbin/mtree -e -p {shlex.quote("/mnt9/" + parent)}; '
               'rc=$?; printf "\nXR26_MTREE_RC=%s\n" "$rc"')
    reply = remote.run(command, spec.encode("ascii"), timeout=120)
    body, marker, code = reply.rpartition("\nXR26_MTREE_RC=")
    if not marker or code.strip() not in {"0", "2"}:
        raise ValueError("Unexpected mtree size verification result")
    if code.strip() == "0" and not body.strip():
        return {row[1] for row in entries}
    if code.strip() != "2" or not body.strip():
        raise ValueError("Inconsistent mtree size verification result")
    if len(entries) == 1:
        return set()
    mid = len(entries) // 2
    return (_matching_sizes(remote, parent, entries[:mid]) |
            _matching_sizes(remote, parent, entries[mid:]))


def _batched_hashes(remote, entries):
    """Retain host SHA-256 readback, batching metadata and bounded cat reads."""
    by_parent = {}
    for row in entries:
        rel = row[1]
        if not _asset_path(rel):
            raise ValueError("Invalid batched hash path")
        by_parent.setdefault(str(PurePosixPath(rel).parent), []).append(row)
    matched_sizes = set()
    for parent, group in by_parent.items():
        matched_sizes.update(_matching_sizes(remote, parent, group))
    statuses = {row[1]: "hash_mismatch" for row in entries}
    chunks = []
    chunk = []
    nbytes = 0
    for row in entries:
        if row[1] not in matched_sizes:
            continue
        size = row[4]
        if chunk and nbytes + size > MAX_BATCH_BYTES:
            chunks.append(chunk)
            chunk = []
            nbytes = 0
        chunk.append(row)
        nbytes += size
    if chunk:
        chunks.append(chunk)
    for chunk in chunks:
        expected = sum(row[4] for row in chunk)
        command = "/bin/cat " + " ".join(shlex.quote("/mnt9/" + row[1]) for row in chunk)
        data = remote.run_bytes(command, timeout=180)
        if len(data) != expected:
            # Boundaries are no longer trustworthy. Fail the entire chunk.
            continue
        view = memoryview(data)
        offset = 0
        for _, rel, _, digest, size in chunk:
            if hashlib.sha256(view[offset:offset + size]).hexdigest() == digest:
                statuses[rel] = "hash_match"
            offset += size
        del view, data
    return statuses


def inventory(remote, checks, *, verify_hashes=False, batch_hashes=False, show_progress=False):
    if batch_hashes and not verify_hashes:
        raise ValueError("Batched hashes require hash verification")
    results = []
    started = time.monotonic()
    # Single shell command per 24 paths, with each path passed as data.
    # Reject symlink components rather than following them outside the volume.
    prelude = """check() (
        name="$1"; kind="$2"
        p="/mnt9"
        oldifs="$IFS"; IFS=/
        set -f
        for component in $name; do
            p="$p/$component"
            if [ -L "$p" ]; then echo linked; exit 0; fi
        done
        IFS="$oldifs"
        if [ "$kind" = f ] && [ -f "$p" ]; then echo present
        elif [ "$kind" = d ] && [ -d "$p" ]; then echo present
        else echo missing; fi
    )
    """
    for start in range(0, len(checks), 24):
        batch = checks[start:start+24]
        if show_progress:
            print(f"Checking files {start + 1}-{start + len(batch)}/{len(checks)}...",
                  file=sys.stderr, flush=True)
        command = prelude + "\n".join(f"check {shlex.quote(rel)} {kind}" for _, rel, kind, _, _ in batch)
        statuses = remote.run(command, timeout=120).splitlines()
        if len(statuses) != len(batch) or any(s not in {"present", "missing", "linked"} for s in statuses):
            raise ValueError("Unexpected inventory response")
        hashes = {}
        if batch_hashes:
            candidates = [row for row, status in zip(batch, statuses)
                          if status == "present" and row[3] is not None and
                          row[4] <= MAX_HASH_BYTES]
            hashes = _batched_hashes(remote, candidates)
        for (group, rel, kind, digest, size), status in zip(batch, statuses):
            if verify_hashes and status == "present" and digest is not None:
                if size > MAX_HASH_BYTES:
                    status = "hash_size_limit"
                elif batch_hashes:
                    status = hashes[rel]
                elif remote._remote_image_size("/mnt9/" + rel) != size:
                    status = "hash_mismatch"
                else:
                    data = remote.run_bytes("/bin/cat " + shlex.quote("/mnt9/" + rel), timeout=180)
                    status = ("hash_match" if len(data) == size and
                              hashlib.sha256(data).hexdigest() == digest else "hash_mismatch")
            results.append({"group": group, "path": rel, "status": status})
        if show_progress:
            print(f"Audit {len(results)}/{len(checks)} files "
                  f"({len(results) / len(checks):.0%}); "
                  f"{time.monotonic() - started:.1f}s elapsed",
                  file=sys.stderr, flush=True)
    return results


def audit(remote, root: Path, *, verify_hashes=False, batch_hashes=False,
          show_progress=False):
    root = Path(root)
    start = time.monotonic()
    state = config.load(root / "flash-state.json")
    need = {"stage_xr_resources", "deploy_runtime_and_assets", "reboot"}
    if (state.get("device_write_performed") is not True or state.get("failure")
            or not need.issubset(state.get("completed", []))):
        raise ValueError("Completed installation checkpoint required")
    expected = state.get("maintenance_target_ecid", "")
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-fA-F]{16}", expected):
        raise ValueError("No valid installation identity")
    checks = manifest_checks(root)
    custom = config.load(root / "make-custom.json")
    digest = custom["system_plan"]["target_volumes"]["XR26-System"]["sha384"]
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{96}", digest):
        raise ValueError("Invalid system image digest")
    verify_identity(remote, int(expected, 16))
    volumes, _ = system_deploy._layout(remote)
    if volumes.get("XR26-System") != "/dev/disk1s9":
        raise ValueError("Unexpected XR26-System device")
    with mounted_system(remote):
        marker = "/mnt9/.xr26-install-state.json"
        remote.run(f"[ -f {marker} ] && [ ! -L {marker} ]")
        observed = json.loads(remote.run(f"/bin/cat {marker}"))
        if observed != {"volume": "XR26-System", "sha384": digest, "state": "complete"}:
            raise ValueError("System installation marker mismatch")
        results = inventory(remote, checks, verify_hashes=verify_hashes,
                            batch_hashes=batch_hashes, show_progress=show_progress)
    summary = {}
    for group in sorted({r["group"] for r in results}):
        summary[group] = dict(Counter(r["status"] for r in results if r["group"] == group))
    return {"device_write_performed": False, "mount_readonly_verified": True,
            "hardware_functionality_verified": False, "hashes_requested": verify_hashes,
            "batched_hashes": batch_hashes,
            "elapsed_seconds": round(time.monotonic() - start, 2),
            "summary": summary, "resources": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True, type=Path,
                        help="Configured workspace directory (parent of xr26-inspector)")
    parser.add_argument("--ssh-key", type=Path, default=config.HOME / "private/maintenance_rsa")
    parser.add_argument("--verify-hashes", action="store_true",
                        help="Read back manifest assets; slower than presence inventory")
    parser.add_argument("--multiplex", action="store_true",
                        help="Opt in to a private persistent SSH session for this audit")
    parser.add_argument("--batch-hashes", action="store_true",
                        help="Batch size checks and host SHA-256 readbacks (requires --verify-hashes)")
    args = parser.parse_args()
    if args.batch_hashes and not args.verify_hashes:
        parser.error("--batch-hashes requires --verify-hashes")
    root = args.workspace / "xr26-inspector"
    with system_deploy.USBRemote(args.ssh_key, multiplex=args.multiplex) as remote:
        result = audit(remote, root, verify_hashes=args.verify_hashes,
                       batch_hashes=args.batch_hashes, show_progress=True)
        result["ssh_multiplex_requested"] = args.multiplex
        result["ssh_multiplex_active"] = remote.multiplex_active
    config.save(root / "hardware-audit.json", result)
    print(json.dumps({k: v for k, v in result.items() if k != "resources"}, indent=2))
    for row in result["resources"]:
        if row["status"] not in ("present", "hash_match"):
            print(row["status"], row["path"])


if __name__ == "__main__":
    main()
