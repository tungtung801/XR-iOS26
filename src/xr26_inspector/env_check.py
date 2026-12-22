import os
import platform
import shutil
import subprocess
from pathlib import Path


NOT_FOUND = "not found"


def _executable(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def _which(name: str) -> str:
    if platform.system() == "Darwin" and name in {"ipsw", "img4", "tsschecker"}:
        checkout = Path(__file__).resolve().parents[2] / "bin" / name
        if _executable(checkout):
            return str(checkout)
    if platform.system() == "Darwin" and name == "usbliter8ctl":
        for folder in (Path("/Applications"), Path.home() / "Applications", Path.home() / "Desktop"):
            candidate = folder / "usbliter8 remote.app/Contents/Resources/Tools/usbliter8ctl"
            if _executable(candidate):
                return str(candidate)
    extra = ["/opt/local/bin", "/opt/homebrew/bin", "/usr/local/bin"]
    found = shutil.which(name)
    if found:
        return found
    for d in extra:
        p = Path(d) / name
        if _executable(p):
            return str(p)
    return NOT_FOUND


def check(folder: Path) -> dict:
    while not folder.exists() and folder != folder.parent:
        folder = folder.parent
    tools = {name: _which(name) for name in
             "xcodebuild clang codesign ldid ipsw img4 irecovery iproxy ssh tsschecker usbliter8ctl mtree idevice_id ideviceinfo".split()}
    sdk = "not found"
    if platform.system() == "Darwin" and shutil.which("xcrun"):
        try:
            result = subprocess.run(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
                                    capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                sdk = result.stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            sdk = "check failed"
    return {"System": platform.platform(), "Disk path": folder,
            "Free space": f"{shutil.disk_usage(folder).free / 1024**3:.1f} GiB",
            "iOS SDK": sdk, **tools}
