"""Read-only APFS volume discovery for an already booted maintenance ramdisk."""
from __future__ import annotations

import re
import subprocess
import time
from pathlib import Path

from .apfs_container import ContainerReader
from .ramdisk_deploy import build_ssh_opts, select_usbmux_device
from .system_plan import NATIVE_VOLUMES, TARGETS

VOLUME_COMMAND = ('for s in /dev/disk1s*; do '
                  'echo "$s:$(/System/Library/Filesystems/apfs.fs/apfs.util -p "$s" 2>/dev/null || true)"; '
                  'done')
IDENTITY_COMMAND = '/usr/local/bin/xr26_roleblock identity'


def parse_volumes(text: str) -> dict[str, str]:
    volumes: dict[str, str] = {}
    for line in text.splitlines():
        match = re.fullmatch(r"(/dev/disk1s\d+):(.+)", line.strip())
        if not match:
            continue
        device, name = match.groups()
        name = name.strip()
        if name in volumes:
            raise ValueError(f"重复卷名: {name}")
        volumes[name] = device
    return volumes


def assess(volumes: dict[str, str], identity: str) -> dict:
    required = {name: f"/dev/disk1s{index}" for index, name in enumerate(NATIVE_VOLUMES, 1)}
    issues = []
    if "N841" not in identity.upper():
        issues.append("未能确认设备 DeviceTree target-type=N841")
    for name, expected in required.items():
        if volumes.get(name) != expected:
            issues.append(f"原生卷 {name} 预期 {expected}，实际 {volumes.get(name, '未发现')}")
    targets = {name: volumes.get(name) for name in TARGETS.values()}
    if any(path is not None and path in required.values() for path in targets.values()):
        issues.append("XR26 目标卷占用了原生卷设备节点")
    return {"native_volumes": {name: volumes.get(name) for name in required},
            "target_volumes": targets, "identity_confirmed": "N841" in identity.upper(),
            "layout_valid": not issues, "volume_roles_verified": False,
            "device_ecid_verified": False, "issues": issues, "read_only": True}


def verify_raw_roles(volumes: dict[str, str], read_block) -> list[dict]:
    records = ContainerReader(read_block).volumes()
    for record in records:
        node = f"/dev/disk1s{record['slot']}"
        if volumes.get(record["name"]) != node:
            raise ValueError(f"APFS 原始块与设备卷名不一致: {record['name']} {node}")
    return records


def inspect(ssh_key: Path, port: int = 2223, timeout: int = 30,
            raw_roles: bool = False) -> dict:
    if not ssh_key.is_file():
        raise FileNotFoundError(ssh_key)
    udid = select_usbmux_device(timeout=timeout)
    proxy = subprocess.Popen(["iproxy", "-u", udid, f"{port}:22"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    options = build_ssh_opts(ssh_key, port)
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            result = subprocess.run(["ssh", *options, VOLUME_COMMAND], capture_output=True, text=True, timeout=12)
            if result.returncode == 0:
                volumes = parse_volumes(result.stdout)
                identity = subprocess.run(["ssh", *options, IDENTITY_COMMAND], capture_output=True,
                                          text=True, timeout=12)
                if identity.returncode != 0:
                    detail = identity.stderr.strip() or "no stderr captured"
                    raise RuntimeError(f"Maintenance identity command failed ({identity.returncode}): {detail}")
                report = assess(volumes, identity.stdout)
                if raw_roles:
                    def read_block(address: int) -> bytes:
                        command = f"/usr/local/bin/xr26_roleblock read {address}"
                        response = subprocess.run(["ssh", *options, command], capture_output=True, timeout=20)
                        if response.returncode or len(response.stdout) != 4096:
                            raise RuntimeError(f"APFS 原始块读取失败: {address}")
                        return response.stdout
                    report["raw_volumes"] = verify_raw_roles(volumes, read_block)
                    report["volume_roles_verified"] = True
                return report
            if proxy.poll() is not None:
                raise RuntimeError("iproxy 在设备连接前退出")
            time.sleep(1)
        raise TimeoutError("等待维护环境 USB SSH 超时")
    finally:
        proxy.terminate()
        try:
            proxy.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proxy.kill()
            proxy.wait()
