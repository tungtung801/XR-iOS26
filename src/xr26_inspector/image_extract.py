"""Extract and verify local OS images from selected user-supplied IPSWs."""
from __future__ import annotations

import hashlib
import plistlib
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from .config import load, save

IMAGE_TYPES = {
    "ipad-os": ("ipad", "OS", {"j210ap", "j211ap", "j217ap", "j218ap"}),
    "ipad-system": ("ipad", "Cryptex1,SystemOS", {"j210ap", "j211ap", "j217ap", "j218ap"}),
    "phone-os": ("phone", "OS", {"n104ap"}),
    "phone-app": ("phone", "Cryptex1,AppOS", {"n104ap"}),
}


def _digests(path: Path, *algorithms: str) -> dict[str, str]:
    """Calculate all requested hashes during a single sequential read."""
    results = {algorithm: hashlib.new(algorithm) for algorithm in algorithms}
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
            for result in results.values():
                result.update(chunk)
    return {algorithm: result.hexdigest() for algorithm, result in results.items()}


def _digest(path: Path, algorithm: str) -> str:
    return _digests(path, algorithm)[algorithm]


def extract_image(kind: str, config: dict, output_root: Path, ipsw_tool: Path,
                  *, force: bool = False) -> dict:
    role, component, boards = IMAGE_TYPES[kind]
    ipsw = Path(config[role]).resolve(strict=True)
    folder = output_root / kind
    folder.mkdir(parents=True, exist_ok=True)
    report_path = folder / "extraction.json"
    with zipfile.ZipFile(ipsw) as archive:
        manifest = plistlib.loads(archive.read("BuildManifest.plist"))
        choices = {
            (item["Manifest"][component]["Info"]["Path"],
             item["Manifest"][component]["Digest"].hex())
            for item in manifest["BuildIdentities"]
            if item.get("Info", {}).get("DeviceClass") in boards and component in item.get("Manifest", {})
        }
        if len(choices) != 1:
            raise ValueError(f"{kind} 清单存在缺失或不一致的镜像条目")
        member, expected_sha384 = choices.pop()
        if Path(member).name != member or not member.endswith((".dmg.aea", ".dmg")):
            raise ValueError(f"不支持的 IPSW 镜像路径: {member}")
        encrypted = member.endswith(".aea")
        if encrypted and not ipsw_tool.is_file():
            raise FileNotFoundError(f"缺少 ipsw 工具: {ipsw_tool}")
        wrapper = folder / member
        image = folder / member.removesuffix(".aea")
        old = load(report_path) if not force else {}
        if (old.get("ipsw") == str(ipsw) and old.get("member") == member
                and old.get("sha384") == expected_sha384 and image.is_file()
                and _digest(image, "sha384") == expected_sha384):
            return {**old, "reused": True}
        info = archive.getinfo(member)
        if shutil.disk_usage(folder).free < info.file_size * (3 if encrypted else 1):
            raise OSError(f"磁盘空间不足以提取与解密 {member}")
        with tempfile.NamedTemporaryFile(dir=folder, delete=False) as temporary:
            temp_path = Path(temporary.name)
            try:
                with archive.open(info) as source:
                    shutil.copyfileobj(source, temporary, length=8 * 1024**2)
                temporary.flush()
                if temp_path.stat().st_size != info.file_size:
                    raise ValueError(f"IPSW 镜像提取大小不符: {member}")
                temp_path.replace(wrapper)
            finally:
                temp_path.unlink(missing_ok=True)
    if encrypted:
        subprocess.run([str(ipsw_tool), "fw", "aea", str(wrapper), "--output", str(folder), "--no-color"], check=True)
    if not image.is_file():
        raise FileNotFoundError(f"解密后镜像缺失: {image}")
    # Plain images and their wrappers are the same file. Avoid a second full
    # disk read while retaining both report digests and the manifest check.
    hashes = _digests(image, "sha384") if encrypted else _digests(image, "sha384", "sha256")
    actual = hashes["sha384"]
    if actual != expected_sha384:
        raise ValueError(f"解密镜像 SHA-384 与 IPSW BuildManifest 不符: {image}")
    report = {"kind": kind, "ipsw": str(ipsw), "member": member,
              "wrapper": str(wrapper),
              "wrapper_sha256": _digest(wrapper, "sha256") if encrypted else hashes["sha256"],
              "image": str(image), "sha384": actual, "manifest_sha384_verified": True}
    save(report_path, report)
    return {**report, "reused": False}
