"""Rebuild the reviewed XR26 audio kernel from the selected local IPSWs.

The builder starts with the iPad A12 kernel, applies the small compatibility
patch set recorded in the boot baseline, relocates XR display and audio KEXTs,
then applies the recorded audio consumer fixes. Every input and output is hash
guarded and the final kernel is repacked and read back through IMG4.
"""
from __future__ import annotations

import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

from .audio_kext_transplant import transplant as transplant_audio_kexts
from .config import load, save
from .checkpoints import verified_outputs_match
from .display_transplant import transplant
from .source_boot import digest

BASE_SHA256 = "48a78c14d093a427e66a55d0a414b4a01383585ba101575e4cb3048038d4b8fd"
V18_SHA256 = "2495553fb9a4bffffde53cffcb4952b2f1d68a075d5c2f7b1b6658e3493d321e"
DISPLAY_SHA256 = "ff209ed23172eb4d64720acb80aa7db3bbe77450608aff125aee1329751815e4"
PRE_AUDIO_SHA256 = "c7babba1437187d71cc79b526986585263fdd945ef268d6742ad1bcdf70858bc"
AUDIO_RELOCATED_SHA256 = "4130c4ef44049254ca55db4492c30a77bdce21b646409846327e44b0903df095"
FINAL_SHA256 = "d47179707bbcb3b5bd6b7433e1cc22a628f6ab9f47551c0850decc0d93f53724"
MAINTENANCE_SHA256 = "98ac6436a2a9fb8af106468da84454545107d4302561ebe1660c6a171a66f0c4"

# These byte anchors are from the independently read-back V83, V84, and V85
# KernelCaches. They break the XR codec start cycle, skip waits for the XR's
# absent haptics interface, and correct the consumers affected by the moved
# audio objects.
AUDIO_RUNTIME_PATCHES = (
    (0x20B4F68, "dd36e297", "000080d2"),
    (0x20AC628, "2d59e297", "000080d2"),
    (0x20AC6F0, "fb58e297", "000080d2"),
    (0x20AC7CC, "c458e297", "000080d2"),
    (0x208E934, "a10240f9", "a19241f9"),
    (0x20C4F70, "e8f241b9", "e81245b9"),
    (0x20C4F78, "e8f201b9", "e81205b9"),
    (0x20CBCFC, "e1be47f9", "e14e41f9"),
    (0x20CBD70, "e1be47f9", "e14e41f9"),
    (0x20CC06C, "e1be47f9", "e14e41f9"),
)

# iPad 23A355 donor kernel compatibility changes, generated from the reviewed
# V13/V18 baseline. Each entry is (file offset, expected bytes, replacement).
BASE_PATCHES = (
    (0x27BE770, "db10c697", "000080d2"),
    (0x27BE7A4, "00100054", "1f2003d5"),
    (0x27BE7B4, "ca10c697", "000080d2"),
    (0x27BEC2C, "ac0fc697", "000080d2"),
    (0x27C487C, "4001", "e002"),
    (0x27D328C, "7b8251b9", "38010014"),
    (0x2CC82E0, "c001", "0e00"),
    (0x2CC82E3, "37", "14"),
    (0x33C3A34, "0835", "1700"),
    (0x33C3A37, "d0", "14"),
)

# Patches after display KEXT relocation. These are compact code/data changes
# and the deliberately populated code cave used by the AKS selector shim.
FINAL_PATCHES = (
    (0x2401208, "e0079f1a", "00008052"),
    (0x2401238, "e0079f1a", "00008052"),
    (0x257e474, "7f2303d5ffc302d1fc6f05a9fa6706a9f85f07a9f65708a9f44f09a9fd7b0aa9fd830291f40305aaf70304aaf6", "00008052c0035fd67f2303d53f040071c37215543f400071887215543f1c007140721554000080d2ff2303d5c0"),
    (0x257e4a2, "03aaf30302aaf50301aaf803", "5fd6682a40b91f0500718101"),
    (0x257e4af, "aa5ba100907b632a91", "54681240f9480100b4"),
    (0x257e4b9, "03", "52"),
    (0x257e4bb, "3959fffeb0398b13915afffeb05ae709911f79007108", "b91f050071e1000054692640f9a90000b4c80080d228"),
    (0x257e4d3, "54f7d302a9f3db01a9f9d700a940fffeb000181291fa0300f9489cc19708eb40b9e84300b9087340f9e84304f8ff330139bf0a00718801005408038052a87ea89bc93b", "f918008052efca0014585880521800bc72ecca00149f2403d5692e40f9c90100b46a3240f95f7900f163010054ab010010cc0380d26d1540382d1500388c0500f1a1ff"),
    (0x257e517, "9029a135911fc128eb36c1288b3001088bb075e5f2d602909a176f40f9f4030191a83bfff0084944f90941159108a942f9e00318aae10315aae2", "54c80380d2683200f918008052dcca0014585880521800bc72d9ca0014311c30070c0262680201fa30070c02737302010430080c03736c730201"),
    (0x2581be8, "20", "00"),
    (0x25a92d8, "7f2303d5", "6954ff17"),
    (0x25b1e50, "ec2a00", "a45bf9"),
    (0x25b1e78, "941300", "ec5bf9"),
    (0x25b1ec0, "8c1300", "585cf9"),
    (0x3304b54, "a0010034", "1f2003d5"),
    (0x338b8c8, "ff8301d1f85f02a9", "20008052ff0f5fd6"),
    (0x33cda68, "a8000037", "1f2003d5"),
    (0x353ef74, "00000000000000000000", "9f2403d5682a40b91f05"),
    (0x353ef7f, "000000", "718101"),
    (0x353ef83, "00000000000000", "54681240f94801"),
    (0x353ef8b, "00000000000000", "b4685240b91f05"),
    (0x353ef93, "0000", "71e1"),
    (0x353ef97, "000000000000", "54692640f9a9"),
    (0x353ef9f, "0000", "b4c8"),
    (0x353efa2, "00000000", "80d22801"),
    (0x353efa7, "0000", "f918"),
    (0x353efaa, "0000000000000000000000", "80523ac8c1175858805218"),
    (0x353efb6, "00000000000000000000000000000000", "bc7237c8c1179f2403d5692e40f9c901"),
    (0x353efc7, "00000000000000", "b46a3240f95f79"),
    (0x353efcf, "000000", "f16301"),
    (0x353efd3, "000000", "54ab01"),
    (0x353efd7, "0000000000000000000000", "10cc0380d26d1540382d15"),
    (0x353efe3, "000000", "388c05"),
    (0x353efe7, "0000000000000000000000", "f1a1ffff54c80380d26832"),
    (0x353eff3, "0000", "f918"),
    (0x353eff6, "0000000000000000000000", "805227c8c1175858805218"),
    (0x353f002, "000000000000000000000000000000000000000000000000000000000000000000000000", "bc7224c8c117311c30070c0262680201fa30070c02737302010430080c03736c73020103"),
    (0x353f028, "00000000000000000000", "9f2403d5692e40f9c901"),
    (0x353f033, "0000000000000000000000", "b46a3240f95f7502f16301"),
    (0x353f03f, "000000", "54ab01"),
    (0x353f043, "0000000000000000000000", "10ac1380d26d1540382d15"),
    (0x353f04f, "000000", "388c05"),
    (0x353f053, "0000000000000000000000", "f1a1ffff54a81380d26832"),
    (0x353f05f, "0000", "f918"),
    (0x353f062, "0000000000000000000000", "80520cc8c1175858805218"),
    (0x353f06e, "0000000000000000000000000000000000000000000000000000", "bc7209c8c11731819a30070c0262680201fa30070c026c740201"),
    (0x353f089, "0000000000000000", "30070c0273620201"),
    (0x353f092, "000000000000000000000000000000000000", "30070c02737302010630080c036378770201"),
    (0x353f0a5, "000000000000000000", "30080c036d75610201"),
    (0x353f0af, "000000000000000000", "30080c037361730201"),
    (0x353f0b9, "000000000000000000", "30080c037366610201"),
    (0x353f0c3, "000000000000000000", "30080c037367730201"),
    (0x353f0cd, "00000000000000000000000000000000000000", "30080c03736c7302010330080c03736d730201"),
    (0x353f0e1, "00000000000000000000", "30090c04736770650201"),
    (0x353f0ec, "00000000000000000000", "30090c04737263640201"),
    (0x353f0f7, "00000000000000000000", "30180c04757569640410"),
)

MAINTENANCE_PATCHES = BASE_PATCHES[:6] + (
    (0x33CDA68, "a8000037", "1f2003d5"),
)


def _apply(data: bytes, patches: tuple[tuple[int, str, str], ...], label: str) -> bytes:
    result = bytearray(data)
    for offset, before_hex, after_hex in patches:
        before = bytes.fromhex(before_hex)
        after = bytes.fromhex(after_hex)
        if len(before) != len(after) or result[offset:offset + len(before)] != before:
            raise ValueError(f"{label} 补丁锚点不符: {offset:#x}")
        result[offset:offset + len(before)] = after
    return bytes(result)


def _im4p_fields(path: Path) -> tuple[str, str]:
    data = path.read_bytes()
    def field(offset: int) -> tuple[int, bytes, int]:
        if offset + 2 > len(data):
            raise ValueError("IM4P DER 截断")
        tag, first = data[offset], data[offset + 1]
        offset += 2
        if first & 0x80:
            width = first & 0x7f
            if not 1 <= width <= 4 or offset + width > len(data):
                raise ValueError("IM4P DER 长度无效")
            size = int.from_bytes(data[offset:offset + width], "big")
            offset += width
        else:
            size = first
        stop = offset + size
        if stop > len(data):
            raise ValueError("IM4P DER 内容越界")
        return tag, data[offset:stop], stop
    tag, body, pos = field(0)
    if tag != 0x30:
        raise ValueError("不是 IM4P 容器")
    pos -= len(body)
    fields = []
    while pos < len(data):
        tag, value, pos = field(pos)
        fields.append((tag, value))
        if len(fields) == 4:
            break
    if len(fields) < 4 or fields[0] != (0x16, b"IM4P"):
        raise ValueError("IM4P 字段无效")
    if fields[1][0] != 0x16 or fields[3][0] != 0x04:
        raise ValueError("IM4P 类型或载荷字段无效")
    return fields[1][1].decode("ascii"), fields[2][1].decode("ascii")


def build(xr_dir: Path, ipad_dir: Path, phone_dir: Path, output: Path, ipsw_tool: Path,
          img4_tool: Path, *, force: bool = False) -> dict:
    for tool in (ipsw_tool, img4_tool):
        if not tool.is_file():
            raise FileNotFoundError(tool)
    xr_raw = xr_dir / "KernelCache.raw"
    ipad_raw = ipad_dir / "KernelCache.raw"
    phone_raw = phone_dir / "KernelCache.raw"
    ipad_im4p = ipad_dir / "KernelCache.im4p"
    output.mkdir(parents=True, exist_ok=True)
    report_path = output / "kernel-build.json"
    old = load(report_path) if not force else {}
    if (old.get("final_sha256") == FINAL_SHA256
            and verified_outputs_match(output, old, ("KernelCache.macho", "KernelCache.im4p"),
                                       pinned={"KernelCache.macho": FINAL_SHA256}, digest=digest)):
        return {**old, "reused": True}
    if digest(ipad_raw) != BASE_SHA256:
        raise ValueError("iPad A12 23A355 KernelCache 原始载荷哈希不符")
    base = _apply(ipad_raw.read_bytes(), BASE_PATCHES, "A12 基础")
    if digest_bytes(base) != V18_SHA256:
        raise ValueError("A12 基础兼容补丁结果不符")
    audio_report = None
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        display = Path(temporary) / "display.macho"
        host = Path(temporary) / "host-v18.macho"
        host.write_bytes(base)
        transplant(host, phone_raw, display)
        relocated = display.read_bytes()
        if digest_bytes(relocated) != DISPLAY_SHA256:
            raise ValueError("显示 KEXT 移植结果不符")
        pre_audio = _apply(relocated, FINAL_PATCHES, "最终基础")
        if digest_bytes(pre_audio) != PRE_AUDIO_SHA256:
            raise ValueError("XR26 音频移植前内核哈希不符")
        pre_audio_path = Path(temporary) / "pre-audio.macho"
        audio_kernel_path = Path(temporary) / "audio.macho"
        pre_audio_path.write_bytes(pre_audio)
        audio_report = transplant_audio_kexts(pre_audio_path, xr_raw, phone_raw,
                                              audio_kernel_path)
        audio_kernel = audio_kernel_path.read_bytes()
        if digest_bytes(audio_kernel) != AUDIO_RELOCATED_SHA256:
            raise ValueError("XR CS42L75 / iPhone 11 audio KEXT transplant result differs")
        final = _apply(audio_kernel, AUDIO_RUNTIME_PATCHES, "audio routing and consumer")
    if digest_bytes(final) != FINAL_SHA256:
        raise ValueError("XR26 KernelCache 最终哈希不符")
    macho = output / "KernelCache.macho"
    macho.write_bytes(final)
    kind, version = _im4p_fields(ipad_im4p)
    im4p = output / "KernelCache.im4p"
    subprocess.run([str(ipsw_tool), "img4", "im4p", "create", str(macho), "--type", kind,
                    "--version", version, "--compress", "lzfse_iboot", "--output",
                    str(im4p), "--no-color"], check=True)
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        readback = Path(temporary) / "KernelCache.macho"
        subprocess.run([str(img4_tool), "-i", str(im4p), "-o", str(readback)], check=True,
                       stdout=subprocess.DEVNULL)
        if digest(readback) != FINAL_SHA256:
            raise ValueError("KernelCache IM4P 回读不符")
    result = {"xr_kernel_sha256": digest(xr_raw), "ipad_kernel_sha256": digest(ipad_raw),
              "phone_kernel_sha256": digest(phone_raw),
              "final_sha256": FINAL_SHA256,
              "files": {"KernelCache.macho": digest(macho), "KernelCache.im4p": digest(im4p)},
              "base_patches": len(BASE_PATCHES), "final_patches": len(FINAL_PATCHES),
              "display_transplant": True,
              "audio_kext_transplant": {
                  "added": sorted(audio_report["transplanted"]),
                  "removed": sorted(audio_report["removed_victims"]),
                  "transplant_sha256": AUDIO_RELOCATED_SHA256,
                  "runtime_patches": len(AUDIO_RUNTIME_PATCHES),
              },
              "offline_verified": True, "reused": False}
    save(report_path, result)
    return result


def build_maintenance(ipad_dir: Path, output: Path, ipsw_tool: Path,
                      img4_tool: Path, *, force: bool = False) -> dict:
    if not ipsw_tool.is_file() or not img4_tool.is_file():
        raise FileNotFoundError("缺少内核 IMG4 工具")
    ipad_raw = ipad_dir / "KernelCache.raw"
    ipad_im4p = ipad_dir / "KernelCache.im4p"
    output.mkdir(parents=True, exist_ok=True)
    report_path = output / "kernel-build.json"
    old = load(report_path) if not force else {}
    if (old.get("final_sha256") == MAINTENANCE_SHA256
            and verified_outputs_match(output, old, ("KernelCache.macho", "KernelCache.im4p"),
                                       pinned={"KernelCache.macho": MAINTENANCE_SHA256}, digest=digest)):
        return {**old, "reused": True}
    if digest(ipad_raw) != BASE_SHA256:
        raise ValueError("iPad A12 23A355 KernelCache 原始载荷哈希不符")
    final = _apply(ipad_raw.read_bytes(), MAINTENANCE_PATCHES, "维护内核")
    if digest_bytes(final) != MAINTENANCE_SHA256:
        raise ValueError("维护内核补丁结果不符")
    macho = output / "KernelCache.macho"
    macho.write_bytes(final)
    kind, version = _im4p_fields(ipad_im4p)
    im4p = output / "KernelCache.im4p"
    subprocess.run([str(ipsw_tool), "img4", "im4p", "create", str(macho), "--type", kind,
                    "--version", version, "--compress", "lzfse_iboot", "--output",
                    str(im4p), "--no-color"], check=True)
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        readback = Path(temporary) / "KernelCache.macho"
        subprocess.run([str(img4_tool), "-i", str(im4p), "-o", str(readback)], check=True,
                       stdout=subprocess.DEVNULL)
        if digest(readback) != MAINTENANCE_SHA256:
            raise ValueError("维护内核 IM4P 回读不符")
    result = {"ipad_kernel_sha256": digest(ipad_raw), "final_sha256": MAINTENANCE_SHA256,
              "files": {"KernelCache.macho": digest(macho), "KernelCache.im4p": digest(im4p)},
              "patches": len(MAINTENANCE_PATCHES), "offline_verified": True, "reused": False}
    save(report_path, result)
    return result


def digest_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
