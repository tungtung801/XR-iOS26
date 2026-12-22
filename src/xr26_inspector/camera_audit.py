"""Read-only comparison of the camera resources actually staged by V85."""
from __future__ import annotations

import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import json
from pathlib import Path
import plistlib
import re
import shlex
import time
from xml.parsers.expat import ExpatError

from . import config, hardware_audit, system_deploy
from .role_apply import verify_identity

NATIVE_CAMERA = "System/Library/PrivateFrameworks/CMCapture.framework/N841/"
ALIAS_CAMERA = "System/Library/PrivateFrameworks/CMCapture.framework/D79/"
AFPP = "System/Library/Isp/afpp/n841/ispane.afpp"
ISP = "usr/standalone/firmware/FUD/ISP.img4"
MAX_BYTES = 64 * 1024**2
VOLUMES = {"System": "/dev/disk1s1", "XR26-System": "/dev/disk1s9",
           "Preboot": "/dev/disk1s6"}


@contextmanager
def mounted_ro(remote, device, mount):
    system_deploy.ensure_mounted(remote, device, mount, readonly=True)
    try:
        found = [(source, flags) for source, target, flags in
                 system_deploy.parse_mounts(remote.run("/sbin/mount")) if target == mount]
        if len(found) != 1 or found[0][0] != device or not ({"ro", "read-only"} & found[0][1]):
            raise ValueError(f"Unexpected read-only mount: {mount}")
        yield
    finally:
        remote.run(f"/usr/local/bin/xr26_fastcopy --umount {mount}", timeout=120)


def read_file(remote, mount, rel, *, limit=MAX_BYTES):
    """Read one regular, bounded, reviewed system resource, never a linked path."""
    if mount not in {"/mnt1", "/mnt9", "/mnt11"} or not hardware_audit._asset_path(rel):
        raise ValueError("Invalid camera resource path")
    path = mount + "/" + rel
    parents = [mount]
    for part in rel.split("/"):
        parents.append(parents[-1] + "/" + part)
    command = " && ".join(f"[ ! -L {shlex.quote(p)} ]" for p in parents)
    command = (f"if ! ( {command} ); then echo linked; "
               f"elif [ -f {shlex.quote(path)} ]; then echo present; else echo missing; fi")
    status = remote.run(command).strip()
    if status in {"linked", "missing"}:
        return None, status
    if status != "present":
        raise ValueError("Unexpected camera inventory response")
    # The two fixed markers are tiny installer-generated text files.
    # Reading them directly avoids recursively enumerating an entire volume
    # via mtree just to obtain the size of a root-level marker.
    if (mount, rel) in {("/mnt11", "active"), ("/mnt9", ".xr26-install-state.json")}:
        data = remote.run_bytes("/bin/cat " + shlex.quote(path), timeout=20)
        return (data, "present") if len(data) <= limit else (None, "size_limit")
    size = remote._remote_image_size(path)
    if not 0 <= size <= limit:
        return None, "size_limit"
    data = remote.run_bytes("/bin/cat " + shlex.quote(path), timeout=180)
    if len(data) != size:
        raise ValueError("Camera resource readback size differs")
    return data, "present"


def inspect_resources(remote):
    comparisons = []
    def compare(label, source_mount, source_path, installed_paths, *, plist=False):
        source, source_status = read_file(remote, source_mount, source_path)
        for name, target in installed_paths:
            installed, status = read_file(remote, "/mnt9", target)
            row = {"resource": label, "target": name, "source_status": source_status,
                   "installed_status": status, "matches_native": None}
            if source is not None and installed is not None:
                row.update(matches_native=hashlib.sha256(source).digest() ==
                                          hashlib.sha256(installed).digest(),
                           source_bytes=len(source), installed_bytes=len(installed))
            if plist:
                for prefix, data in (("source", source), ("installed", installed)):
                    if data is not None:
                        try:
                            value = plistlib.loads(data)
                            row[prefix + "_valid_dictionary_plist"] = isinstance(value, dict)
                        except (ValueError, TypeError, plistlib.InvalidFileException,
                                OverflowError, ExpatError):
                            row[prefix + "_valid_dictionary_plist"] = False
            comparisons.append(row)

    for filename in ("AVCaptureSession.plist", "CameraSetup.plist"):
        compare(filename, "/mnt1", NATIVE_CAMERA + filename,
                (("N841", NATIVE_CAMERA + filename), ("D79", ALIAS_CAMERA + filename)),
                plist=True)
    compare("ispane.afpp", "/mnt1", AFPP, (("n841", AFPP),))
    raw, status = read_file(remote, "/mnt11", "active", limit=4096)
    active = raw.decode("ascii", errors="replace").strip() if raw is not None else ""
    if not re.fullmatch(r"[0-9A-Fa-f]{96}", active):
        raise ValueError(f"Unexpected native Preboot active reference ({status})")
    compare("ISP.img4", "/mnt11", active + "/" + ISP, (("XR26-System", ISP),))
    return comparisons


def audit(remote, root):
    start = time.monotonic()
    root = Path(root)
    flash = config.load(root / "flash-state.json")
    required = {"stage_xr_resources", "deploy_runtime_and_assets", "reboot"}
    if (flash.get("device_write_performed") is not True or flash.get("failure")
            or not required.issubset(flash.get("completed", []))):
        raise ValueError("Completed XR26 installation checkpoint required")
    ecid = flash.get("maintenance_target_ecid", "")
    if not isinstance(ecid, str) or not re.fullmatch(r"[0-9a-fA-F]{16}", ecid):
        raise ValueError("Invalid installation identity")
    digest = config.load(root / "make-custom.json")["system_plan"]["target_volumes"]["XR26-System"]["sha384"]
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{96}", digest):
        raise ValueError("Invalid system image digest")
    verify_identity(remote, int(ecid, 16))
    volumes, _ = system_deploy._layout(remote)
    if any(volumes.get(name) != dev for name, dev in VOLUMES.items()):
        raise ValueError("Unexpected camera audit volume layout")
    with ExitStack() as stack:
        # This existing context rejects any already-mounted internal volumes.
        stack.enter_context(hardware_audit.mounted_system(remote))
        stack.enter_context(mounted_ro(remote, VOLUMES["System"], "/mnt1"))
        stack.enter_context(mounted_ro(remote, VOLUMES["Preboot"], "/mnt11"))
        raw, _ = read_file(remote, "/mnt1", "System/Library/CoreServices/SystemVersion.plist",
                           limit=1024**2)
        if raw is None:
            raise ValueError("Native system version unavailable")
        version = plistlib.loads(raw)
        if (version.get("ProductVersion"), version.get("ProductBuildVersion")) != ("18.7.12", "22H390"):
            raise ValueError("Unexpected native system version")
        raw, _ = read_file(remote, "/mnt9", ".xr26-install-state.json", limit=1024**2)
        if raw is None or json.loads(raw) != {"volume": "XR26-System", "sha384": digest, "state": "complete"}:
            raise ValueError("XR26-System installation marker mismatch")
        rows = inspect_resources(remote)
    return {"device_write_performed": False, "mount_readonly_verified": True,
            "camera_functionality_verified": False, "comparisons": rows,
            "matches": sum(row["matches_native"] is True for row in rows),
            "elapsed_seconds": round(time.monotonic() - start, 2)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True, type=Path)
    parser.add_argument("--ssh-key", type=Path, default=config.HOME / "private/maintenance_rsa")
    args = parser.parse_args()
    root = args.workspace / "xr26-inspector"
    with system_deploy.USBRemote(args.ssh_key, multiplex=True) as remote:
        results = audit(remote, root)
    config.save(root / "camera-audit.json", results)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
