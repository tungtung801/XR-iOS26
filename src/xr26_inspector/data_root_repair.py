"""Check or correct only the installed XR26-Data root directory metadata."""
from __future__ import annotations

import json
import re
from contextlib import contextmanager
from pathlib import Path

from . import boot_transport, data_prepare, system_deploy
from .config import load, save
from .role_apply import verify_identity

DEVICE = data_prepare.DATA_DEVICE
MOUNT = data_prepare.DATA_MOUNT
EXPECTED = data_prepare.DATA_ROOT_SPEC
LEGACY = b". type=dir uid=0 gid=0 mode=0644\n..\n"
CHECK = f'/usr/sbin/mtree -e -p {MOUNT} || [ "$?" -eq 2 ]'


@contextmanager
def _mounted(remote, *, readonly: bool):
    if re.search(r"/dev/disk1s\d+", remote.run("/sbin/mount")):
        raise ValueError("An internal APFS volume is already mounted; stop and inspect")
    system_deploy.ensure_mounted(remote, DEVICE, MOUNT, readonly=readonly)
    try:
        mounts = [(source, flags) for source, target, flags in
                  system_deploy.parse_mounts(remote.run("/sbin/mount")) if target == MOUNT]
        if (len(mounts) != 1 or mounts[0][0] != DEVICE
                or bool({"ro", "read-only"} & mounts[0][1]) != readonly):
            raise ValueError("Unexpected XR26-Data mount state")
        yield
    finally:
        remote.run(f"/usr/local/bin/xr26_fastcopy --umount {MOUNT}", timeout=120)


def _inspect(remote, image_hash: str) -> dict:
    marker = f"{MOUNT}/.xr26-data-state.json"
    remote.run(f"[ -d {MOUNT} ] && [ ! -L {MOUNT} ] && [ -f {marker} ] && [ ! -L {marker} ]")
    installed = json.loads(remote.run(f"/bin/cat {marker}"))
    if installed != {"source_sha384": image_hash, "state": "complete"}:
        raise ValueError("XR26-Data marker differs from the completed system image")
    diff = remote.run(CHECK, EXPECTED).strip()
    if not diff:
        return {"matches_expected": True, "matches_known_bad": False, "differences": ""}
    legacy_diff = remote.run(CHECK, LEGACY).strip()
    return {"matches_expected": False, "matches_known_bad": not legacy_diff, "differences": diff}


def repair(config: dict, ssh_key: Path, *, execute: bool = False) -> dict:
    root = Path(config["workspace"]) / "xr26-inspector"
    custom = load(root / "make-custom.json")
    flash = load(root / "flash-state.json")
    if (custom.get("offline_prepared") is not True or custom.get("boot_candidates_ready") is not True
            or flash.get("device_write_performed") is not True
            or "reboot" not in flash.get("completed", []) or flash.get("failure")):
        raise ValueError("A completed XR26 installation is required")
    proof = boot_transport.validate_maintenance(root / "maintenance-candidate-v12o", hash_payloads=False)
    ecid = proof["target"]["ECID"]
    target = f"{ecid:016X}"
    if flash.get("maintenance_target_ecid") != target:
        raise ValueError("Maintenance identity does not match the installation checkpoint")
    image_hash = custom["system_plan"]["target_volumes"]["XR26-System"]["sha384"]
    if not isinstance(image_hash, str) or not re.fullmatch(r"[0-9a-f]{96}", image_hash):
        raise ValueError("Invalid system image digest")
    state = {"target_ecid": target, "target_volume": "XR26-Data", "target_device": DEVICE,
             "expected": {"uid": 501, "gid": 20, "mode": "0755"},
             "device_write_performed": False, "data_roles_modified": False,
             "system_images_reuploaded": False, "dry_run": not execute}
    report = root / "data-root-repair-state.json"
    with system_deploy.USBRemote(ssh_key) as remote:
        verify_identity(remote, ecid)
        volumes, _ = system_deploy._layout(remote)
        if volumes.get("Data") != "/dev/disk1s2" or volumes.get("XR26-Data") != DEVICE:
            raise ValueError("Unexpected native or XR26-Data device location")
        with _mounted(remote, readonly=True):
            before = _inspect(remote, image_hash)
        state["before"] = before
        if not execute or before["matches_expected"]:
            state["completed"] = before["matches_expected"]
            save(report, state)
            return state
        if not before["matches_known_bad"]:
            save(report, state)
            raise ValueError("Root metadata differs from both official and reviewed legacy state; preserved")
        with _mounted(remote, readonly=False):
            live = _inspect(remote, image_hash)
            if live != before:
                raise ValueError("XR26-Data metadata changed during preflight")
            state.update(device_write_attempted=True, device_write_performed=None)
            save(report, state)
            changed = data_prepare._ensure_data_root_metadata(remote)
            after = _inspect(remote, image_hash)
            if not after["matches_expected"]:
                raise ValueError("Data root metadata readback failed")
            state.update(device_write_performed=changed, after=after)
        state["completed"] = True
        save(report, state)
    return state
