"""Rebuild reviewed XR 22H390 iBSS/iBEC from official stock payloads."""
from __future__ import annotations

import hashlib
import subprocess
import tempfile
from pathlib import Path

from .config import load, save
from .checkpoints import verified_outputs_match
from .source_boot import digest

STOCK_SHA256 = "8d748ce2190a5889ecd4933bd212f90d1308d44d8cee1880ed92b4bbeb057753"
EXPECTED_SHA256 = "aec4bf779999b3b424307d9ded5b84716f3367ada29d3d5cde438f8a85a9293a"
BOOT_ARGS = b"rd=disk1s9 -v wdt=-1 debug=0x2014e keepsyms=1 serial=3 v3.internal=1 wlan.factory=1"
MAINTENANCE_BOOT_ARGS = b"rd=md0 -v wdt=-1 debug=0x2014e keepsyms=1 serial=3"
PATCHES = (
    (0x29CEC, bytes.fromhex("c0010034"), bytes.fromhex("0e000014")),
    (0x2C198, bytes.fromhex("e00314aa"), bytes.fromhex("000080d2")),
    (0x2FA88, bytes.fromhex("620600b042643591"), bytes.fromhex("a20800d042402091")),
    (0x145810, bytes(96), BOOT_ARGS + bytes(96 - len(BOOT_ARGS))),
)

MAINTENANCE_PATCHES = (
    (0x29CEC, bytes.fromhex("c001"), bytes.fromhex("0e00")),
    (0x29CEF, bytes.fromhex("34"), bytes.fromhex("14")),
    (0x2C198, bytes.fromhex("e00314aa"), bytes.fromhex("000080d2")),
    (0x2FA88, bytes.fromhex("6206"), bytes.fromhex("a208")),
    (0x2FA8B, bytes.fromhex("b0"), bytes.fromhex("d0")),
    (0x2FA8D, bytes.fromhex("6435"), bytes.fromhex("4020")),
    (0x145810, bytes(len(MAINTENANCE_BOOT_ARGS)), MAINTENANCE_BOOT_ARGS),
)


def patch_stock(data: bytes) -> bytes:
    if hashlib.sha256(data).hexdigest() != STOCK_SHA256:
        raise ValueError("XR 22H390 原始 iBoot 哈希不符合已审查版本")
    result = bytearray(data)
    for offset, before, after in PATCHES:
        if len(before) != len(after) or result[offset:offset + len(before)] != before:
            raise ValueError(f"XR iBoot 补丁锚点不符: {offset:#x}")
        result[offset:offset + len(before)] = after
    final = bytes(result)
    if hashlib.sha256(final).hexdigest() != EXPECTED_SHA256:
        raise ValueError("XR iBoot 补丁结果与历史实机包不符")
    if final.count(BOOT_ARGS + b"\x00") != 1:
        raise ValueError("XR iBoot 启动参数不唯一")
    return final


def patch_maintenance_stock(data: bytes) -> bytes:
    if hashlib.sha256(data).hexdigest() != STOCK_SHA256:
        raise ValueError("XR 22H390 原始 iBoot 哈希不符合已审查版本")
    result = bytearray(data)
    for offset, before, after in MAINTENANCE_PATCHES:
        if result[offset:offset + len(before)] != before:
            raise ValueError(f"维护 iBoot 补丁锚点不符: {offset:#x}")
        result[offset:offset + len(before)] = after
    if bytes(result).count(MAINTENANCE_BOOT_ARGS) != 1:
        raise ValueError("维护 iBoot 启动参数不唯一")
    return bytes(result)


def build(stock_dir: Path, output: Path, img4_tool: Path, *, force: bool = False) -> dict:
    if not img4_tool.is_file():
        raise FileNotFoundError(img4_tool)
    output.mkdir(parents=True, exist_ok=True)
    report_path = output / "iboot-build.json"
    old = load(report_path) if not force else {}
    if (old.get("stock_sha256") == STOCK_SHA256 and old.get("patched_sha256") == EXPECTED_SHA256
            and verified_outputs_match(output, old, ("iBSS.raw", "iBEC.raw", "iBEC.im4p"),
                                       pinned={"iBSS.raw": EXPECTED_SHA256, "iBEC.raw": EXPECTED_SHA256},
                                       digest=digest)):
        return {**old, "reused": True}
    for name in ("iBSS", "iBEC"):
        original = stock_dir / f"{name}.raw"
        if not original.is_file():
            raise FileNotFoundError(original)
        (output / f"{name}.raw").write_bytes(patch_stock(original.read_bytes()))
    stock_im4p = stock_dir / "iBEC.im4p"
    output_im4p = output / "iBEC.im4p"
    subprocess.run([str(img4_tool), "-i", str(stock_im4p), "-R", str(output / "iBEC.raw"),
                    "-T", "ibec", "-o", str(output_im4p)], check=True)
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        unpacked = Path(temporary) / "iBEC.raw"
        subprocess.run([str(img4_tool), "-i", str(output_im4p), "-o", str(unpacked)], check=True,
                       stdout=subprocess.DEVNULL)
        if digest(unpacked) != EXPECTED_SHA256:
            raise ValueError("重封装 iBEC IM4P 载荷回读不符")
    files = {name: digest(output / name) for name in ("iBSS.raw", "iBEC.raw", "iBEC.im4p")}
    result = {"stock_sha256": STOCK_SHA256, "patched_sha256": EXPECTED_SHA256,
              "boot_args": BOOT_ARGS.decode(), "files": files,
              "source_only": True, "offline_verified": True, "reused": False}
    save(report_path, result)
    return result


def build_maintenance(stock_dir: Path, output: Path, img4_tool: Path,
                      *, force: bool = False) -> dict:
    """Build the md0 SSH-ramdisk iBoot pair from the same XR IPSW."""
    if not img4_tool.is_file():
        raise FileNotFoundError(img4_tool)
    output.mkdir(parents=True, exist_ok=True)
    report_path = output / "iboot-build.json"
    old = load(report_path) if not force else {}
    if (old.get("boot_args") == MAINTENANCE_BOOT_ARGS.decode()
            and old.get("stock_sha256") == STOCK_SHA256
            and verified_outputs_match(output, old, ("iBSS.raw", "iBEC.raw", "iBEC.im4p"),
                                       pinned={}, digest=digest)):
        return {**old, "reused": True}
    for name in ("iBSS", "iBEC"):
        original = stock_dir / f"{name}.raw"
        if not original.is_file():
            raise FileNotFoundError(original)
        (output / f"{name}.raw").write_bytes(patch_maintenance_stock(original.read_bytes()))
    output_im4p = output / "iBEC.im4p"
    subprocess.run([str(img4_tool), "-i", str(stock_dir / "iBEC.im4p"), "-R",
                    str(output / "iBEC.raw"), "-T", "ibec", "-o", str(output_im4p)],
                   check=True)
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        unpacked = Path(temporary) / "iBEC.raw"
        subprocess.run([str(img4_tool), "-i", str(output_im4p), "-o", str(unpacked)], check=True,
                       stdout=subprocess.DEVNULL)
        if digest(unpacked) != digest(output / "iBEC.raw"):
            raise ValueError("维护 iBEC IM4P 载荷回读不符")
    result = {"stock_sha256": STOCK_SHA256, "boot_args": MAINTENANCE_BOOT_ARGS.decode(),
              "files": {name: digest(output / name) for name in ("iBSS.raw", "iBEC.raw", "iBEC.im4p")},
              "source_only": True, "offline_verified": True, "reused": False}
    save(report_path, result)
    return result
