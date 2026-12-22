"""Build an SSH maintenance ramdisk from the selected official iPad IPSW."""
from __future__ import annotations

import hashlib
import os
import plistlib
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

from .config import load, save
from .source_boot import digest
from .trustcache_v1 import code_directory_hashes

SSH_ENTRIES = (
    "bin/sh",
    "usr/local/bin/dropbear", "usr/local/bin/dropbearkey",
    "private/etc/dropbear/dropbear_rsa_host_key",
)
SSH_TAR_SHA256 = "f5a54a76c2ccfbbcb4402464fae70cca508ff8dfa042914878e26e24e8622170"


def _plist_mount(image: Path, *, readonly: bool = False,
                 owners_on: bool | None = None) -> tuple[str, Path]:
    owners = readonly if owners_on is None else owners_on
    command = ["hdiutil", "attach", "-nobrowse", "-owners", "on" if owners else "off", "-plist"]
    if readonly:
        command.append("-readonly")
    attached = plistlib.loads(subprocess.check_output([*command, str(image)]))
    entities = attached.get("system-entities", [])
    mounts = [Path(row["mount-point"]) for row in entities if row.get("mount-point")]
    mounted_rows = [row for row in entities if row.get("mount-point")]
    if len(mounted_rows) != 1:
        raise ValueError("维护 ramdisk 挂载点或设备节点不唯一")
    mounted_dev = mounted_rows[0].get("dev-entry")
    if not mounted_dev:
        raise ValueError("维护 ramdisk 缺少挂载设备节点")
    parent = re.sub(r"s\d+$", "", mounted_dev)
    if not re.fullmatch(r"/dev/disk\d+", parent):
        raise ValueError("维护 ramdisk 设备节点格式无效")
    return parent, mounts[0]


def _copy_member(archive: tarfile.TarFile, member_name: str, mount: Path) -> dict:
    member = archive.getmember(member_name)
    if not member.isfile() or member.issym() or member.islnk():
        raise ValueError(f"SSH payload 不是普通文件: {member_name}")
    output = mount / member_name
    output.parent.mkdir(parents=True, exist_ok=True)
    stream = archive.extractfile(member)
    if stream is None:
        raise ValueError(f"SSH payload 无法读取: {member_name}")
    with stream, output.open("wb") as destination:
        shutil.copyfileobj(stream, destination, length=1024 * 1024)
    output.chmod(0o600 if member_name.endswith("host_key") else 0o755)
    return {"path": "/" + member_name, "bytes": output.stat().st_size,
            "sha256": digest(output), "mode": oct(output.stat().st_mode & 0o777)}


def _plist() -> bytes:
    job = {
        "Label": "local.xr26.maintenance",
        "ProgramArguments": ["/usr/local/bin/xrdiag"],
        "RunAtLoad": True,
        "KeepAlive": False,
        "UserName": "root",
        "StandardOutPath": "/dev/console",
        "StandardErrorPath": "/dev/console",
        "EnvironmentVariables": {"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
                                  "HOME": "/var/root", "XRDIAG_TEST_ID": "xr26-maintenance"},
    }
    return plistlib.dumps(job, fmt=plistlib.FMT_XML, sort_keys=True)


def _build_c_tool(source: Path, entitlements: Path, output: Path,
                  *, frameworks: tuple[str, ...] = (), opt: str = "-Os") -> None:
    ldid = shutil.which("ldid") or "/opt/local/bin/ldid"
    if not Path(ldid).is_file():
        raise FileNotFoundError("ldid is required to sign the maintenance binary")
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], text=True).strip()
    temporary = output.with_name(output.name + ".building")
    try:
        cmd = ["xcrun", "--sdk", "iphoneos", "clang", "-target", "arm64-apple-ios12.0",
               "-isysroot", sdk, opt, "-Wall", "-Wextra", "-Werror",
               str(source)]
        for fw in frameworks:
            cmd.extend(["-framework", fw])
        cmd.extend(["-o", str(temporary)])
        subprocess.run(cmd, check=True)
        subprocess.run([ldid, "-S" + str(entitlements), str(temporary)], check=True)
        signed = plistlib.loads(subprocess.check_output([ldid, "-e", str(temporary)]))
        if signed != plistlib.loads(entitlements.read_bytes()):
            raise ValueError(f"{output.name} entitlements readback mismatch")
        arch = subprocess.check_output(["lipo", "-archs", str(temporary)], text=True).split()
        if arch != ["arm64"]:
            raise ValueError(f"{output.name} has the wrong architecture: {arch}")
        load_commands = subprocess.check_output(["otool", "-l", str(temporary)], text=True)
        if len(re.findall(r"(?m)^\s*cmd LC_UUID\s*$", load_commands)) != 1:
            raise ValueError(f"{output.name} must contain exactly one LC_UUID load command")
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)


def _build_service(source: Path, entitlements: Path, output: Path) -> None:
    _build_c_tool(source, entitlements, output, frameworks=("CoreFoundation", "IOKit"), opt="-Os")


def build(ramdisk_raw: Path, helper: Path, ssh_payload: Path, ssh_public_key: Path,
          output: Path, ipsw_tool: Path, img4_tool: Path, *, force: bool = False) -> dict:
    service_source = Path(__file__).resolve().parent / "device/xr26_maintenance_init.c"
    fastcopy_source = Path(__file__).resolve().parent / "device/xr26_fastcopy.c"
    service_entitlements = Path(__file__).resolve().parent / "device/xr26_maintenance_init.entitlements.plist"
    builder_source = Path(__file__).resolve()
    for path in (ramdisk_raw, helper, ssh_payload, ssh_public_key, ipsw_tool, img4_tool,
                 service_source, fastcopy_source, service_entitlements, builder_source):
        if not path.is_file():
            raise FileNotFoundError(path)
    if digest(ssh_payload) != SSH_TAR_SHA256:
        raise ValueError("SSH payload SHA-256 不符，拒绝使用未知设备二进制")
    key = ssh_public_key.read_bytes().strip()
    if not key.startswith(b"ssh-rsa ") or b"\n" in key:
        raise ValueError("Maintenance Dropbear requires a single RSA public key")
    output.mkdir(parents=True, exist_ok=True)
    report_path = output / "ramdisk-build.json"
    inputs = {str(path.resolve()): digest(path) for path in
              (ramdisk_raw, helper, ssh_payload, ssh_public_key, ipsw_tool,
               service_source, fastcopy_source, service_entitlements, builder_source)}
    service = output / "xrdiag"
    fastcopy = output / "xr26_fastcopy"
    old = load(report_path) if not force else {}
    if (old.get("inputs") == inputs and old.get("offline_verified") is True
            and service.is_file() and old.get("service_sha256") == digest(service)
            and fastcopy.is_file() and old.get("fastcopy_sha256") == digest(fastcopy)
            and all((output / name).is_file() and digest(output / name) == record.get("sha256")
                    for name, record in old.get("files", {}).items()) and old.get("files")):
        return {**old, "reused": True}
    _build_service(service_source, service_entitlements, service)
    _build_c_tool(fastcopy_source, service_entitlements, fastcopy, opt="-O2")
    image = output / "RestoreRamDisk.dmg"
    shutil.copyfile(ramdisk_raw, image)
    device, mount = _plist_mount(image)
    injected = []
    removed_jobs = []
    try:
        jobs = mount / "System/Library/LaunchDaemons"
        template_job = jobs / "com.apple.restored_external.plist"
        template_binary = mount / "usr/local/bin/restored_external"
        if not template_job.is_file() or not template_binary.is_file():
            raise FileNotFoundError("Official ramdisk restore templates are missing")
        var_dir = mount / "private/var"
        root_dir = var_dir / "root"
        root_ssh = root_dir / ".ssh"
        root_template = var_dir / "tmp"
        ssh_template = var_dir / "logs"
        key_template = jobs / "com.apple.ReportCrash.plist"
        if (root_dir.exists() or not root_template.is_dir() or not ssh_template.is_dir()
                or list(root_template.iterdir())
                or not key_template.is_file()):
            raise ValueError("Official ramdisk lacks the reviewed root-owned SSH templates")
        removed_jobs.append({"path": "/System/Library/LaunchDaemons/com.apple.ReportCrash.plist",
                             "sha256": digest(key_template), "reused_as": "/private/var/root/.ssh/authorized_keys"})
        root_template.rename(root_dir)
        ssh_template.rename(root_ssh)
        root_dir.chmod(0o755)
        root_ssh.chmod(0o700)
        (var_dir / "tmp").mkdir(mode=0o777)
        (var_dir / "logs").mkdir(mode=0o755)
        key_template.write_bytes(key + b"\n")
        key_template.chmod(0o600)
        root_key = key_template.rename(root_ssh / "authorized_keys")
        injected.append({"path": "/private/var/root/.ssh/authorized_keys",
                         "bytes": root_key.stat().st_size, "sha256": digest(root_key), "mode": "0o600"})
        for job in jobs.glob("*.plist"):
            if job != template_job:
                removed_jobs.append({"path": "/" + str(job.relative_to(mount)),
                                     "sha256": digest(job)})
                job.unlink()
        with tarfile.open(ssh_payload, "r:gz") as archive:
            names = set(archive.getnames())
            for name in SSH_ENTRIES:
                if name not in names:
                    raise ValueError(f"SSH payload 缺少文件: {name}")
                injected.append(_copy_member(archive, name, mount))
        role_path = mount / "usr/local/bin/xr26_roleblock"
        role_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(helper, role_path)
        role_path.chmod(0o755)
        injected.append({"path": "/usr/local/bin/xr26_roleblock", "bytes": role_path.stat().st_size,
                         "sha256": digest(role_path), "mode": "0o755",
                         "cdhashes": [item[0].hex() for item in code_directory_hashes(helper)]})
        fastcopy_path = mount / "usr/local/bin/xr26_fastcopy"
        shutil.copyfile(fastcopy, fastcopy_path)
        fastcopy_path.chmod(0o755)
        injected.append({"path": "/usr/local/bin/xr26_fastcopy", "bytes": fastcopy_path.stat().st_size,
                         "sha256": digest(fastcopy_path), "mode": "0o755",
                         "cdhashes": [item[0].hex() for item in code_directory_hashes(fastcopy)]})
        authorized = mount / "private/var/mobile/.ssh/authorized_keys"
        authorized.parent.mkdir(parents=True, exist_ok=True)
        authorized.write_bytes(key + b"\n")
        authorized.chmod(0o600)
        injected.append({"path": "/private/var/mobile/.ssh/authorized_keys",
                         "bytes": authorized.stat().st_size, "sha256": digest(authorized),
                         "mode": "0o600"})
        template_binary.write_bytes(service.read_bytes())
        template_binary.chmod(0o755)
        service_on_disk = template_binary.rename(mount / "usr/local/bin/xrdiag")
        injected.append({"path": "/usr/local/bin/xrdiag", "bytes": service_on_disk.stat().st_size,
                         "sha256": digest(service_on_disk), "mode": "0o755",
                         "cdhashes": [item[0].hex() for item in code_directory_hashes(service)]})
        template_job.write_bytes(_plist())
        launchd = template_job.rename(jobs / "local.xr26.maintenance.plist")
        launchd.chmod(0o644)
        injected.append({"path": "/System/Library/LaunchDaemons/local.xr26.maintenance.plist",
                         "bytes": launchd.stat().st_size, "sha256": digest(launchd), "mode": "0o644"})
    finally:
        subprocess.run(["hdiutil", "detach", device], check=True)
    im4p = output / "RestoreRamDisk.im4p"
    subprocess.run([str(ipsw_tool), "img4", "im4p", "create", str(image), "--type", "rdsk",
                    "--version", "1", "--compress", "none", "--output", str(im4p),
                    "--no-color"], check=True)
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        readback = Path(temporary) / "RestoreRamDisk.dmg"
        subprocess.run([str(img4_tool), "-i", str(im4p), "-o", str(readback)], check=True,
                       stdout=subprocess.DEVNULL)
        if digest(readback) != digest(image):
            raise ValueError("RestoreRamDisk IM4P 回读不符")
        verify_dev, verify_mount = _plist_mount(readback, readonly=True)
        try:
            jobs = sorted(path.name for path in (verify_mount / "System/Library/LaunchDaemons").glob("*.plist"))
            if jobs != ["local.xr26.maintenance.plist"]:
                raise ValueError(f"Unexpected launch jobs in final ramdisk: {jobs}")
            if (verify_mount / "usr/local/bin/restored_external").exists():
                raise ValueError("Restore executable remains in final ramdisk")
            for item in injected:
                if item["path"] == "/private/var/root/.ssh/authorized_keys":
                    continue
                path = verify_mount / item["path"].lstrip("/")
                if not path.is_file() or digest(path) != item["sha256"]:
                    raise ValueError(f"Final ramdisk file readback mismatch: {path}")
            for name, mode in (("private/var/root", 0o755),
                               ("private/var/root/.ssh", 0o700)):
                path = verify_mount / name
                if path.stat().st_uid != 0 or path.stat().st_mode & 0o777 != mode:
                    raise ValueError(f"Root SSH ownership or mode mismatch: {path}")
            if (verify_mount / "usr/local/bin/xrdiag").stat().st_uid != 0:
                raise ValueError("Maintenance service lost root ownership")
            if (verify_mount / "System/Library/LaunchDaemons/local.xr26.maintenance.plist").stat().st_uid != 0:
                raise ValueError("Maintenance launch job lost root ownership")
        finally:
            subprocess.run(["hdiutil", "detach", verify_dev], check=True)
        content_dev, content_mount = _plist_mount(readback, readonly=True, owners_on=False)
        try:
            root_key = content_mount / "private/var/root/.ssh/authorized_keys"
            if (not root_key.is_file() or root_key.read_bytes() != key + b"\n"
                    or root_key.stat().st_mode & 0o777 != 0o600):
                raise ValueError("Final root authorized_keys content or mode mismatch")
        finally:
            subprocess.run(["hdiutil", "detach", content_dev], check=True)
    result = {"inputs": inputs, "injected": injected, "removed_autostart_jobs": removed_jobs,
              "service_sha256": digest(service), "fastcopy_sha256": digest(fastcopy),
              "files": {"RestoreRamDisk.dmg": {"bytes": image.stat().st_size,
                                                 "sha256": digest(image)},
                        "RestoreRamDisk.im4p": {"bytes": im4p.stat().st_size,
                                                 "sha256": digest(im4p)}},
              "ssh_payload_sha256": SSH_TAR_SHA256, "offline_verified": True,
              "device_tested": False, "reused": False}
    save(report_path, result)
    return result
