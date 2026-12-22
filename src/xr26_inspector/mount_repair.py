"""Repair the UUID-less early mount executable without reinstalling XR26."""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
from contextlib import contextmanager
from pathlib import Path

from . import boot_transport, disk_ssh, image_mount, overlays_build, system_deploy, trustcache, workflow
from .config import load, save
from .image_provenance import verify_mounted_phone_os
from .role_apply import verify_identity
from .runtime_build import sha256

DEVICE = "/dev/disk1s9"
MOUNT = "/mnt9"
PARENT = MOUNT + "/sbin"
TARGET = PARENT + "/mount"
BACKUP = TARGET + ".xr26-p06"
TEMP = TARGET + ".xr26-p07-new"


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _build(root: Path, config: dict, custom: dict, old_hash: str) -> dict:
    """Build only mount, using the verified official OS for its entitlements."""
    image = Path(custom["images"]["phone-os"]).resolve(strict=True)
    ipsw = Path(config["phone"]).resolve(strict=True)
    plan = custom["system_plan"]["target_volumes"]["XR26-System"]
    if (Path(plan["image"]).resolve() != image
            or Path(plan["source_ipsw"]).resolve() != ipsw
            or plan.get("manifest_sha384_verified") is not True
            or plan.get("bytes") != image.stat().st_size):
        raise ValueError("Official OS image differs from the prepared installation plan")
    source = overlays_build.default_source() / "mount_single.c"
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], text=True).strip()
    clang = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "clang", "--version"], text=True).splitlines()[0]
    inputs = {"legacy_mount": old_hash, "source": sha256(source),
              "builder": sha256(Path(overlays_build.__file__)), "sdk": sdk, "clang": clang,
              "image": str(image), "image_sha384": plan["sha384"], "ipsw": str(ipsw)}
    folder = root / "mount-repair"
    folder.mkdir(parents=True, exist_ok=True)
    output = folder / "mount"
    report_path = folder / "build.json"
    report = load(report_path)
    if (report.get("inputs") == inputs and output.is_file() and not output.is_symlink()
            and report.get("sha256") == sha256(output)
            and overlays_build.uuid_count(output) == 1):
        subprocess.run(["codesign", "--verify", "--strict", str(output)], check=True)
        return {**report, "reused": True}
    if load(root / "mount-repair-state.json").get("device_write_attempted"):
        raise ValueError("Repair may have already written the device; preserve the existing repair artifact")
    temporary = output.with_name("mount.building")
    try:
        with image_mount.mounted_os(image, ipsw, verifier=lambda *_: None) as mounted:
            provenance = verify_mounted_phone_os(mounted, ipsw)
            if provenance["image_sha384"] != plan["sha384"]:
                raise ValueError("Mounted OS image digest differs from the installed system plan")
            original = mounted / "sbin/mount"
            stock = sha256(original)
            overlays_build.compile_mount(source, original, temporary, sdk)
        report = {"inputs": inputs, "stock_sha256": stock, "sha256": sha256(temporary),
                  "cdhash": trustcache.get_cdhash(temporary).hex(), "uuid_verified": True}
        temporary.replace(output)
        save(report_path, report)
        return {**report, "reused": False}
    finally:
        temporary.unlink(missing_ok=True)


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
            raise ValueError("Unexpected mount state for XR26-System")
        yield
    finally:
        remote.run(f"/usr/local/bin/xr26_fastcopy --umount {MOUNT}", timeout=120)


def _present(remote, path: str) -> bool:
    found = remote.run(f"[ -f {path} ] && echo YES || echo NO").strip()
    if found not in ("YES", "NO"):
        raise ValueError(f"Cannot inspect {path}")
    return found == "YES"


def _read(remote, path: str) -> bytes:
    return remote.run_bytes(f"/bin/cat {path}", timeout=120)


def _inspect(remote, old_hash: str, new_hash: str, stock_hash: str, image_hash: str) -> tuple[bytes, bool]:
    paths = (PARENT, TARGET, BACKUP, TEMP, TARGET + ".orig", MOUNT + "/.xr26-install-state.json")
    remote.run("for p in " + " ".join(paths) + '; do [ ! -L "$p" ] || exit 1; done')
    remote.run(f"[ -d {PARENT} ]")
    marker = json.loads(remote.run(f"/bin/cat {MOUNT}/.xr26-install-state.json"))
    if (marker.get("volume"), marker.get("state"), marker.get("sha384")) != (
            "XR26-System", "complete", image_hash):
        raise ValueError("Installed system marker differs from the prepared image")
    if _digest(_read(remote, TARGET + ".orig")) != stock_hash:
        raise ValueError("Original Apple mount backup differs from the verified official OS")
    current = _read(remote, TARGET)
    current_hash = _digest(current)
    if current_hash not in (old_hash, new_hash):
        raise ValueError("Installed mount has unexpected bytes; preserved")
    backup = _present(remote, BACKUP)
    if backup and _digest(_read(remote, BACKUP)) != old_hash:
        raise ValueError("Existing P06 mount backup has unexpected bytes; preserved")
    if current_hash == new_hash and not backup:
        raise ValueError("Repaired mount is present without the verified P06 backup")
    if _present(remote, TEMP) and _digest(_read(remote, TEMP)) != new_hash:
        raise ValueError("An unrelated or incomplete temporary mount exists; preserved")
    return current, backup


def _metadata(remote, path: str, data: bytes, *, repair: bool) -> None:
    name = Path(path).name
    spec = f". type=dir\n  {name} type=file uid=0 gid=0 mode=0755 size={len(data)}\n..\n".encode()
    if repair:
        remote.run(f"/usr/sbin/mtree -U -e -p {PARENT} >/dev/null", spec)
    check = f'/usr/sbin/mtree -e -p {PARENT} || [ "$?" -eq 2 ]'
    if remote.run(check, spec).strip():
        raise ValueError(f"Executable metadata mismatch: {path}")


def _stage(remote, old_hash: str, data: bytes, stock_hash: str, image_hash: str) -> bool:
    new_hash = _digest(data)
    current, has_backup = _inspect(remote, old_hash, new_hash, stock_hash, image_hash)
    if _digest(current) == new_hash:
        _metadata(remote, TARGET, data, repair=False)
        return False
    if not has_backup:
        remote.run(f"/bin/cat > {BACKUP}", current, timeout=120)
        _metadata(remote, BACKUP, current, repair=True)
        if _digest(_read(remote, BACKUP)) != old_hash:
            raise ValueError("P06 mount backup readback failed")
    if not _present(remote, TEMP):
        remote.run(f"/bin/cat > {TEMP}", data, timeout=120)
    _metadata(remote, TEMP, data, repair=True)
    if _digest(_read(remote, TEMP)) != new_hash:
        raise ValueError("Rebuilt mount readback failed before replacement")
    # Recheck the old executable immediately before the atomic replacement.
    if _digest(_read(remote, TARGET)) != old_hash or _digest(_read(remote, BACKUP)) != old_hash:
        raise ValueError("Mount or its backup changed before replacement")
    remote.run(f"[ ! -L {TARGET} ] && [ ! -L {TEMP} ] && [ ! -L {BACKUP} ]")
    remote.run(f"/bin/mv -f {TEMP} {TARGET}", timeout=120)
    if _digest(_read(remote, TARGET)) != new_hash:
        raise ValueError("Rebuilt mount readback failed after replacement")
    _metadata(remote, TARGET, data, repair=False)
    return True


def repair(config: dict, ssh_key: Path, ipsw_tool: Path, img4_tool: Path, *, execute: bool = False) -> dict:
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
        raise ValueError("The installation checkpoint does not match the maintenance target")
    raw = root / "source-disk-bundle"
    raw_report = load(raw / "readback.json")
    if (raw_report.get("boot_mode") != "disk" or not custom.get("ipsw_sha256")
            or raw_report.get("input_ipsw_sha256") != custom["ipsw_sha256"]):
        raise ValueError("Existing raw disk source differs from the selected IPSWs")
    legacy = workflow.overlay_inputs(root)["mount"]
    old_hash = sha256(legacy)
    if overlays_build.uuid_count(legacy) != 0:
        raise ValueError("Existing local mount is not the UUID-less legacy artifact")
    for path in (ssh_key, ipsw_tool, img4_tool):
        if not path.is_file():
            raise FileNotFoundError(path)
    built = _build(root, config, custom, old_hash)
    fixed = root / "mount-repair/mount"
    data = fixed.read_bytes()
    if _digest(data) != built["sha256"] or built["sha256"] == old_hash:
        raise ValueError("Repaired mount artifact differs from its build record")
    overlays_build.require_uuid(fixed)
    state_path = root / "mount-repair-state.json"
    previous = load(state_path)
    state = {"target_ecid": target, "legacy_sha256": old_hash, "repaired_sha256": built["sha256"],
             "uuid_verified": True, "ticket_refresh_required": True, "system_images_reuploaded": False,
             "data_role_modified": False, "device_write_performed": False, "completed": False}
    if previous.get("device_write_attempted"):
        for key in ("target_ecid", "legacy_sha256", "repaired_sha256"):
            if previous.get(key) != state[key]:
                raise ValueError("An earlier repair may have written different bytes; preserve checkpoint")
    if not execute:
        return {**state, "dry_run": True}
    image_hash = custom["system_plan"]["target_volumes"]["XR26-System"]["sha384"]
    with system_deploy.USBRemote(ssh_key) as remote:
        verify_identity(remote, ecid)
        volumes, _ = system_deploy._layout(remote)
        if volumes.get("XR26-System") != DEVICE:
            raise ValueError("XR26-System location differs")
        with _mounted(remote, readonly=True):
            _inspect(remote, old_hash, built["sha256"], built["stock_sha256"], image_hash)
        print("Refreshing existing disk boot metadata for the rebuilt mount", flush=True)
        disk_ssh.refresh_existing_disk_candidate(root, ipsw_tool, img4_tool,
                                                  additional_binaries={"mount": fixed})
        if trustcache.missing_cdhashes(raw / "RestoreTrustCache.bin", {"mount": fixed}):
            raise ValueError("Refreshed disk TrustCache does not contain the rebuilt mount")
        state.update(device_write_attempted=True, device_write_performed=None)
        save(state_path, state)
        with _mounted(remote, readonly=False):
            state["device_write_performed"] = _stage(remote, old_hash, data, built["stock_sha256"], image_hash)
        state["completed"] = True
        save(state_path, state)
    return state
