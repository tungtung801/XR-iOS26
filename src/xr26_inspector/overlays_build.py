"""Build XR26 mount wrapper and one-instruction usermanagerd compatibility binary."""
from __future__ import annotations

import plistlib
import re
import shutil
import subprocess
from pathlib import Path

from .config import load, save
from .image_provenance import verify_mounted_phone_os
from .macho_patch import resign_with_entitlements
from .runtime_build import sha256
from .trustcache import get_cdhash

USERMANAGERD_OFFSET = 0x52E20
USERMANAGERD_ORIGINAL = bytes.fromhex("00060034")
USERMANAGERD_REPLACEMENT = bytes.fromhex("30000014")
USERMANAGERD_STOCK_SHA256 = "5d6920281406b9760fcf8ada27d10e167a987c1c5ffea36e14b5bdb4ef76d5e6"


def default_source() -> Path:
    checkout = Path(__file__).resolve().parents[2] / "overlays"
    return checkout if checkout.is_dir() else Path(__file__).resolve().parent / "overlays"


def _entitlements(binary: Path) -> dict:
    ldid = shutil.which("ldid") or "/opt/local/bin/ldid"
    return plistlib.loads(subprocess.check_output([ldid, "-e", str(binary)]))


def uuid_count(binary: Path) -> int:
    commands = subprocess.check_output(["otool", "-l", str(binary)], text=True)
    return len(re.findall(r"(?m)^\s*cmd LC_UUID\s*$", commands))


def require_uuid(binary: Path) -> None:
    if uuid_count(binary) != 1:
        raise ValueError(f"Early boot executable must contain exactly one LC_UUID: {binary.name}")


def compile_mount(source: Path, original: Path, output: Path, sdk: str) -> None:
    subprocess.run(["xcrun", "--sdk", "iphoneos", "clang", "-target", "arm64e-apple-ios18.0",
                    "-isysroot", sdk, "-O2", "-Wall", "-Wextra", "-Werror",
                    str(source), "-framework", "CoreFoundation", "-framework", "IOKit",
                    "-o", str(output)], check=True)
    resign_with_entitlements(original, output, "com.apple.mount")
    subprocess.run(["codesign", "--verify", "--strict", str(output)], check=True)
    if _entitlements(original) != _entitlements(output):
        raise ValueError("Mount wrapper entitlements differ from the official executable")
    require_uuid(output)


def build(mounted_root: Path, phone_ipsw: Path, source_dir: Path, output_dir: Path,
          *, force: bool = False) -> dict:
    provenance = verify_mounted_phone_os(mounted_root, phone_ipsw)
    mount_source = source_dir / "mount_single.c"
    original_mount = mounted_root / "sbin/mount"
    original_user = mounted_root / "usr/libexec/usermanagerd"
    for path in (mount_source, original_mount, original_user):
        if not path.is_file():
            raise FileNotFoundError(path)
    if sha256(original_user) != USERMANAGERD_STOCK_SHA256:
        raise ValueError("usermanagerd 原件与已审核 23A355 哈希不符")
    input_hashes = {str(path.resolve()): sha256(path) for path in
                    (mount_source, original_mount, original_user, Path(__file__).resolve())}
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], text=True).strip()
    clang = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "clang", "--version"], text=True).splitlines()[0]
    output_dir.mkdir(parents=True, exist_ok=True)
    mount_out = output_dir / "mount"
    user_out = output_dir / "usermanagerd"
    report_path = output_dir / "build.json"
    old = load(report_path) if not force else {}
    reusable = (old.get("inputs") == input_hashes and old.get("sdk") == sdk and old.get("clang") == clang
                and all(path.is_file() and old.get("files", {}).get(path.name, {}).get("sha256") == sha256(path)
                        for path in (mount_out, user_out))
                and all(uuid_count(path) == 1 for path in (mount_out, user_out)))
    if not reusable:
        temporary_mount = mount_out.with_name(mount_out.name + ".building")
        temporary_user = user_out.with_name(user_out.name + ".building")
        try:
            compile_mount(mount_source, original_mount, temporary_mount, sdk)
            data = bytearray(original_user.read_bytes())
            if data[USERMANAGERD_OFFSET:USERMANAGERD_OFFSET + 4] != USERMANAGERD_ORIGINAL:
                raise ValueError("usermanagerd 指令前态不符")
            data[USERMANAGERD_OFFSET:USERMANAGERD_OFFSET + 4] = USERMANAGERD_REPLACEMENT
            temporary_user.write_bytes(data)
            resign_with_entitlements(original_user, temporary_user, "com.apple.usermanagerd")
            for source, output in ((original_mount, temporary_mount), (original_user, temporary_user)):
                subprocess.run(["codesign", "--verify", "--strict", str(output)], check=True)
                if _entitlements(source) != _entitlements(output):
                    raise ValueError(f"签名 entitlements 未保留: {output}")
            require_uuid(temporary_user)
            temporary_mount.replace(mount_out)
            temporary_user.replace(user_out)
        finally:
            temporary_mount.unlink(missing_ok=True)
            temporary_user.unlink(missing_ok=True)
    files = {path.name: {"sha256": sha256(path), "bytes": path.stat().st_size,
                         "cdhash": get_cdhash(path).hex()} for path in (mount_out, user_out)}
    report = {"inputs": input_hashes, "sdk": sdk, "clang": clang,
              "image_provenance": provenance, "files": files,
              "uuid_verified": True, "device_tested": False, "reused": reusable}
    save(report_path, report)
    return report
