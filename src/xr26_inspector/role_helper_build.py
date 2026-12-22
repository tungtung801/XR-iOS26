"""Build the hash-guarded maintenance APFS block helper from repository source."""
from __future__ import annotations

import plistlib
import re
import shutil
import subprocess
from pathlib import Path

from .config import load, save
from .runtime_build import sha256


def default_sources() -> Path:
    checkout = Path(__file__).resolve().parents[2] / "device"
    return checkout if checkout.is_dir() else Path(__file__).resolve().parent / "device"


def build_helper(source_dir: Path, output_dir: Path, *, force: bool = False) -> dict:
    source = source_dir / "xr26_roleblock.c"
    entitlements = source_dir / "xr26_roleblock.entitlements.plist"
    for path in (source, entitlements):
        if not path.is_file():
            raise FileNotFoundError(path)
    ldid = shutil.which("ldid") or "/opt/local/bin/ldid"
    if not Path(ldid).is_file():
        raise FileNotFoundError("缺少 ldid")
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], text=True).strip()
    clang = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "clang", "--version"], text=True).splitlines()[0]
    inputs = {str(path.resolve()): sha256(path) for path in (source, entitlements, Path(__file__).resolve())}
    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / "xr26_roleblock"
    report_path = output_dir / "build.json"
    old = load(report_path) if not force else {}
    if (old.get("inputs") == inputs and old.get("sdk") == sdk and old.get("clang") == clang
            and output.is_file() and old.get("sha256") == sha256(output)):
        return {**old, "reused": True}
    temporary = output.with_name(output.name + ".building")
    try:
        subprocess.run(["xcrun", "--sdk", "iphoneos", "clang", "-target", "arm64-apple-ios18.0",
                        "-isysroot", sdk, "-O2", "-Wall", "-Wextra", "-Werror",
                        "-framework", "IOKit", "-framework", "CoreFoundation",
                        str(source), "-o", str(temporary)], check=True)
        subprocess.run([ldid, "-S" + str(entitlements), str(temporary)], check=True)
        actual_entitlements = plistlib.loads(subprocess.check_output([ldid, "-e", str(temporary)]))
        if actual_entitlements != plistlib.loads(entitlements.read_bytes()):
            raise ValueError("维护工具 entitlements 回读不符")
        archs = subprocess.check_output(["lipo", "-archs", str(temporary)], text=True).split()
        if archs != ["arm64"]:
            raise ValueError(f"维护工具架构不符: {archs}")
        load_commands = subprocess.check_output(["otool", "-l", str(temporary)], text=True)
        if len(re.findall(r"(?m)^\s*cmd LC_UUID\s*$", load_commands)) != 1:
            raise ValueError("Maintenance APFS helper must contain exactly one LC_UUID load command")
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
    report = {"inputs": inputs, "sdk": sdk, "clang": clang, "arch": "arm64",
              "sha256": sha256(output), "bytes": output.stat().st_size,
              "device_tested": False, "ramdisk_packaged": False}
    save(report_path, report)
    return {**report, "reused": False}
