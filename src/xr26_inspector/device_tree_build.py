"""Build the XR26 disk DeviceTree from the XR 22H390 stock DeviceTree."""
from __future__ import annotations

import hashlib
import struct
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .config import load, save
from .checkpoints import verified_outputs_match
from .source_boot import digest

STOCK_SHA256 = "a62d565e5c7537a7aca96b5cce89f6f1111ca48a3b06c179cf0ee570bc6be269"
EXPECTED_SHA256 = "5e257502d707fe4b69351f9b80b66f903d677861021d95f0ccab11d024e6569f"
MAINTENANCE_SHA256 = "2a4bb81b080d8fd1a612ce647067acfe722642df9bedeb52fad3bf2ed1013476"


@dataclass
class Property:
    name: str
    value: bytes
    flag: int = 0

    def encode(self) -> bytes:
        key = self.name.encode("ascii")
        if len(key) >= 32 or self.flag not in (0, 0x80000000):
            raise ValueError("DeviceTree 属性名或标志无效")
        return (key.ljust(32, b"\0") + struct.pack("<I", len(self.value) | self.flag)
                + self.value + bytes(-len(self.value) % 4))


@dataclass
class Node:
    properties: list[Property] = field(default_factory=list)
    children: list["Node"] = field(default_factory=list)

    @property
    def name(self) -> str:
        match = [item for item in self.properties if item.name == "name"]
        if len(match) != 1:
            raise ValueError("DeviceTree 节点名称不唯一")
        return match[0].value.rstrip(b"\0").decode("ascii")

    def prop(self, name: str) -> Property:
        match = [item for item in self.properties if item.name == name]
        if len(match) != 1:
            raise ValueError(f"DeviceTree 属性不存在或不唯一: {name}")
        return match[0]

    def set(self, name: str, value: bytes, *, expected: bytes | None = None) -> None:
        found = [item for item in self.properties if item.name == name]
        if len(found) > 1:
            raise ValueError(f"DeviceTree 属性重复: {name}")
        if found:
            if expected is not None and found[0].value != expected:
                raise ValueError(f"DeviceTree 补丁前值不符: {name}")
            found[0].value = value
        elif expected is not None:
            raise ValueError(f"DeviceTree 属性缺失: {name}")
        else:
            self.properties.append(Property(name, value))

    def remove_property(self, name: str, expected: bytes) -> None:
        item = self.prop(name)
        if item.value != expected:
            raise ValueError(f"DeviceTree 待删除属性内容不符: {name}")
        self.properties.remove(item)

    def remove_child(self, name: str) -> None:
        found = [item for item in self.children if item.name == name]
        if len(found) != 1:
            raise ValueError(f"DeviceTree 待删除节点不存在或不唯一: {name}")
        self.children.remove(found[0])

    def path(self, path: str) -> "Node":
        node = self
        for part in path.strip("/").split("/"):
            if not part:
                continue
            found = [item for item in node.children if item.name == part]
            if len(found) != 1:
                raise ValueError(f"DeviceTree 路径不存在或不唯一: {path}")
            node = found[0]
        return node

    def encode(self) -> bytes:
        return (struct.pack("<II", len(self.properties), len(self.children))
                + b"".join(item.encode() for item in self.properties)
                + b"".join(item.encode() for item in self.children))


def _parse_node(data: bytes, offset: int, depth: int) -> tuple[Node, int]:
    if depth > 128 or offset + 8 > len(data):
        raise ValueError("DeviceTree 节点深度或长度无效")
    count, children = struct.unpack_from("<II", data, offset)
    if count > 4096 or children > 4096:
        raise ValueError("DeviceTree 节点数量无效")
    offset += 8
    node = Node()
    for _ in range(count):
        if offset + 36 > len(data):
            raise ValueError("DeviceTree 属性越界")
        name = data[offset:offset + 32].split(b"\0", 1)[0].decode("ascii")
        length = struct.unpack_from("<I", data, offset + 32)[0]
        offset += 36
        size = length & 0x7FFFFFFF
        if offset + ((size + 3) & ~3) > len(data):
            raise ValueError("DeviceTree 属性值越界")
        node.properties.append(Property(name, data[offset:offset + size], length & 0x80000000))
        offset += (size + 3) & ~3
    for _ in range(children):
        child, offset = _parse_node(data, offset, depth + 1)
        node.children.append(child)
    return node, offset


def parse(data: bytes) -> Node:
    node, offset = _parse_node(data, 0, 0)
    if offset != len(data) or node.encode() != data:
        raise ValueError("DeviceTree 解码后无法逐字节回读")
    return node


def patch_stock(data: bytes) -> bytes:
    if hashlib.sha256(data).hexdigest() != STOCK_SHA256:
        raise ValueError("XR 22H390 原始 DeviceTree 哈希不符")
    root = parse(data)
    root.path("/arm-io/i2c1").remove_child("mic-temp-sens1")
    root.path("/arm-io/i2c1").remove_child("mic-temp-sens2")
    root.path("/arm-io").remove_child("pearl-sep")
    root.path("/arm-io/spmi").set("compatible", b"aapl,spmi\0", expected=b"spmi,gen0\0")
    root.path("/arm-io/spmi").set("gen", struct.pack("<I", 0))
    root.path("/chosen").set("disable-transport-rm", struct.pack("<I", 1), expected=bytes(4))
    root.path("/chosen").set("sepfw-load-at-boot", bytes(4), expected=struct.pack("<I", 1))
    root.path("/defaults").remove_property("content-protect", b"")
    root.path("/filesystems").set("DoNotUseSEP", struct.pack("<I", 1))
    root.path("/filesystems/fstab/data-vol").set("vol.fs_name", b"XR26-Data\0", expected=b"Data\0")
    root.path("/filesystems/fstab/preboot-vol").set("vol.fs_type", b"rw\0", expected=b"ro\0")
    root.path("/product").set("unique-model", b"D79AP\0")
    root.path("/product").set("sub-product-type", b"iPhone11,8\0")
    root.path("/product").set("fdr-product-type", b"iPhone11,8\0")
    result = root.encode()
    if hashlib.sha256(result).hexdigest() != EXPECTED_SHA256:
        raise ValueError("XR26 DeviceTree 与历史包字节不符")
    check = parse(result)
    if (check.prop("target-type").value != b"N841\0"
            or check.path("/filesystems/fstab/data-vol").prop("vol.fs_name").value != b"XR26-Data\0"):
        raise ValueError("XR 设备标识或 Data 挂载点失效")
    return result


def patch_maintenance_stock(data: bytes) -> bytes:
    if hashlib.sha256(data).hexdigest() != STOCK_SHA256:
        raise ValueError("XR 22H390 原始 DeviceTree 哈希不符")
    root = parse(data)
    spmi = root.path("/arm-io/spmi")
    spmi.set("compatible", b"aapl,spmi\0", expected=b"spmi,gen0\0")
    spmi.set("gen", struct.pack("<I", 0))
    result = root.encode()
    if hashlib.sha256(result).hexdigest() != MAINTENANCE_SHA256:
        raise ValueError("维护 DeviceTree 与已审查结果不符")
    return result


def im4p_version(path: Path) -> str:
    data = path.read_bytes()
    def field(offset: int) -> tuple[int, bytes, int]:
        if offset + 2 > len(data):
            raise ValueError("IM4P DER 截断")
        tag, first = data[offset:offset + 2]
        offset += 2
        if first & 0x80:
            width = first & 0x7F
            if not 1 <= width <= 4 or offset + width > len(data):
                raise ValueError("IM4P DER 长度无效")
            size = int.from_bytes(data[offset:offset + width], "big")
            offset += width
        else:
            size = first
        if offset + size > len(data):
            raise ValueError("IM4P DER 内容越界")
        return tag, data[offset:offset + size], offset + size
    tag, body, pos = field(0)
    if tag != 0x30 or pos != len(data):
        raise ValueError("不是完整 IM4P DER 容器")
    tag, marker, pos = field(pos - len(body))
    if tag != 0x16 or marker != b"IM4P":
        raise ValueError("IM4P 标识无效")
    tag, kind, pos = field(pos)
    if tag != 0x16 or kind != b"dtre":
        raise ValueError("DeviceTree IM4P 类型无效")
    tag, version, _ = field(pos)
    if tag != 0x16:
        raise ValueError("DeviceTree IM4P 版本无效")
    return version.decode("ascii")


def build(stock_dir: Path, output: Path, ipsw_tool: Path, img4_tool: Path,
          *, force: bool = False) -> dict:
    for tool in (ipsw_tool, img4_tool):
        if not tool.is_file():
            raise FileNotFoundError(tool)
    output.mkdir(parents=True, exist_ok=True)
    report_path = output / "devicetree-build.json"
    old = load(report_path) if not force else {}
    if (old.get("stock_sha256") == STOCK_SHA256 and old.get("patched_sha256") == EXPECTED_SHA256
            and verified_outputs_match(output, old, ("DeviceTree.dtb", "DeviceTree.im4p"),
                                       pinned={"DeviceTree.dtb": EXPECTED_SHA256}, digest=digest)):
        return {**old, "reused": True}
    raw = output / "DeviceTree.dtb"
    raw.write_bytes(patch_stock((stock_dir / "DeviceTree.raw").read_bytes()))
    im4p = output / "DeviceTree.im4p"
    version = im4p_version(stock_dir / "DeviceTree.im4p")
    subprocess.run([str(ipsw_tool), "img4", "im4p", "create", str(raw), "--type", "dtre",
                    "--version", version, "--compress", "lzfse_iboot", "--output",
                    str(im4p), "--no-color"], check=True)
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        unpacked = Path(temporary) / "DeviceTree.dtb"
        subprocess.run([str(img4_tool), "-i", str(im4p), "-o", str(unpacked)], check=True,
                       stdout=subprocess.DEVNULL)
        if digest(unpacked) != EXPECTED_SHA256:
            raise ValueError("XR26 DeviceTree IM4P 回读不符")
    result = {"stock_sha256": STOCK_SHA256, "patched_sha256": EXPECTED_SHA256,
              "files": {name: digest(output / name) for name in ("DeviceTree.dtb", "DeviceTree.im4p")},
              "offline_verified": True, "reused": False}
    save(report_path, result)
    return result


def build_maintenance(stock_dir: Path, output: Path, ipsw_tool: Path, img4_tool: Path,
                      *, force: bool = False) -> dict:
    if not ipsw_tool.is_file() or not img4_tool.is_file():
        raise FileNotFoundError("缺少 DeviceTree IMG4 工具")
    output.mkdir(parents=True, exist_ok=True)
    report_path = output / "devicetree-build.json"
    old = load(report_path) if not force else {}
    if (old.get("patched_sha256") == MAINTENANCE_SHA256
            and verified_outputs_match(output, old, ("DeviceTree.dtb", "DeviceTree.im4p"),
                                       pinned={"DeviceTree.dtb": MAINTENANCE_SHA256}, digest=digest)):
        return {**old, "reused": True}
    raw = output / "DeviceTree.dtb"
    raw.write_bytes(patch_maintenance_stock((stock_dir / "DeviceTree.raw").read_bytes()))
    im4p = output / "DeviceTree.im4p"
    version = im4p_version(stock_dir / "DeviceTree.im4p")
    subprocess.run([str(ipsw_tool), "img4", "im4p", "create", str(raw), "--type", "dtre",
                    "--version", version, "--compress", "lzfse_iboot", "--output",
                    str(im4p), "--no-color"], check=True)
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        unpacked = Path(temporary) / "DeviceTree.dtb"
        subprocess.run([str(img4_tool), "-i", str(im4p), "-o", str(unpacked)], check=True,
                       stdout=subprocess.DEVNULL)
        if digest(unpacked) != MAINTENANCE_SHA256:
            raise ValueError("维护 DeviceTree IM4P 回读不符")
    result = {"stock_sha256": STOCK_SHA256, "patched_sha256": MAINTENANCE_SHA256,
              "files": {name: digest(output / name) for name in ("DeviceTree.dtb", "DeviceTree.im4p")},
              "spmi_compatibility": True, "offline_verified": True, "reused": False}
    save(report_path, result)
    return result
