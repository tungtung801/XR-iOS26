"""Read-only audit of SEP firmware provenance in a local XR26 build."""
from __future__ import annotations

import argparse
import hashlib
import json
import plistlib
from pathlib import Path
import stat
import zipfile

from .source_boot import selected_identity

MAX_MANIFEST = 32 * 1024**2
MAX_COMPONENT = 64 * 1024**2
MAX_REPORT = 4 * 1024**2


def _regular(path: Path) -> Path:
    if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("Expected a regular, non-symlink file")
    return path


def _hashes(path: Path) -> tuple[int, str, str]:
    path = _regular(path)
    size = path.stat().st_size
    if not 0 < size <= MAX_COMPONENT:
        raise ValueError("Unexpected component size")
    with path.open("rb") as stream:
        data = stream.read(MAX_COMPONENT + 1)
    if len(data) != size:
        raise ValueError("Component size changed during read")
    return size, hashlib.sha256(data).hexdigest(), hashlib.sha384(data).hexdigest()


def _report(path: Path) -> dict:
    with _regular(path).open("rb") as stream:
        data = stream.read(MAX_REPORT + 1)
    if len(data) > MAX_REPORT:
        raise ValueError("Report too large")
    result = json.loads(data)
    if not isinstance(result, dict):
        raise ValueError("Invalid report structure")
    return result


def _stock(ipsw: Path) -> tuple[str, str, int, str, str]:
    with zipfile.ZipFile(_regular(ipsw)) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError("Duplicate IPSW members")
        info = archive.getinfo("BuildManifest.plist")
        if not 0 < info.file_size <= MAX_MANIFEST:
            raise ValueError("Unexpected BuildManifest size")
        manifest = plistlib.loads(archive.read(info))
        if (manifest["ProductVersion"], manifest["ProductBuildVersion"]) != ("18.7.12", "22H390"):
            raise ValueError("Expected native XR baseline 18.7.12 (22H390)")
        if "iPhone11,8" not in manifest["SupportedProductTypes"]:
            raise ValueError("IPSW does not declare XR support")
        identity = selected_identity(manifest, "n841ap")
        components = identity["Manifest"]
        sep = components["SEP"]
        member = sep["Info"]["Path"]
        if components["RestoreSEP"]["Info"]["Path"] != member:
            raise ValueError("Native SEP and RestoreSEP paths disagree")
        if not isinstance(member, str) or Path(member).is_absolute() or ".." in Path(member).parts:
            raise ValueError("Invalid member path")
        info = archive.getinfo(member)
        if not 0 < info.file_size <= MAX_COMPONENT:
            raise ValueError("Unexpected SEP size")
        data = archive.read(info)
    sha256 = hashlib.sha256(data).hexdigest()
    sha384 = hashlib.sha384(data).hexdigest()
    if sep["Digest"].hex() != sha384:
        raise ValueError("Native SEP member digest mismatch")
    return "22H390", member, len(data), sha256, sha384


def audit(ipsw: Path, workspace: Path) -> dict:
    build, member, size, sha256, sha384 = _stock(ipsw)
    root = workspace / "xr26-inspector"
    stock = root / "stock-boot-inputs"
    report = _report(stock / "source-inputs.json")
    xr = report["roles"]["xr"]
    record = xr["components"]["RestoreSEP"]
    raw_record = record["payload"]
    stock_hash = _hashes(stock / "xr/RestoreSEP.im4p")
    raw_size, raw_sha, _ = _hashes(stock / "xr/RestoreSEP.raw")
    checks = {
        "stock_manifest_digest_matches": True,
        "stock_report_source_matches": (
            report.get("stock_inputs_verified") is True
            and xr.get("build") == build
            and record.get("member") == member
            and record.get("verified_digest_key") == "SEP"
            and record.get("bytes") == size
            and record.get("sha256") == sha256
            and record.get("sha384") == sha384
        ),
        "staged_container_matches_ipsw": stock_hash == (size, sha256, sha384),
        "staged_raw_matches_extraction_report": (
            raw_record.get("container_sha256") == sha256
            and raw_record.get("raw_sha256") == raw_sha
            and raw_record.get("raw_bytes") == raw_size
        ),
    }
    for label, folder in (
        ("raw_bundle", root / "source-disk-bundle"),
        ("disk_candidate", root / "boot-candidate-v59"),
    ):
        checks[label + "_container_matches"] = (
            _hashes(folder / "RestoreSEP.im4p") == stock_hash
        )
        checks[label + "_raw_matches"] = (
            _hashes(folder / "RestoreSEP.bin")[:2] == (raw_size, raw_sha)
        )
    ticketed = root / "boot-candidate-v59/ticketed"
    packaging = _report(ticketed / "packaging.json")
    packed = packaging["files"]["SEP.img4"]
    packed_size, packed_sha, _ = _hashes(ticketed / "SEP.img4")
    checks["packaged_container_matches_readback_report"] = (
        packaging.get("final_containers_offline_verified") is True
        and packed.get("bytes") == packed_size
        and packed.get("sha256") == packed_sha
    )
    checks["packaged_payload_hash_report_matches_staged_raw"] = (
        packed.get("payload_sha256") == raw_sha
    )
    return {
        "native_build": build,
        "checks": checks,
        "all_checks_passed": all(checks.values()),
        "device_contacted": False,
        "device_write_performed": False,
        "firmware_signature_independently_verified": False,
        "packaged_payload_independently_decoded": False,
        "runtime_sep_compatibility_verified": False,
        "activation_verified": False,
        "interpretation": "Local bytes and recorded digests only; a pass does not establish SEP readiness.",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ipsw", required=True, type=Path)
    parser.add_argument("--workspace", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        result = audit(args.ipsw, args.workspace)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, zipfile.BadZipFile, plistlib.InvalidFileException):
        parser.exit(2, "Audit could not complete: missing, invalid, mismatched or unreadable local input. No device contacted.\n")
    print(json.dumps(result, indent=2))
    return 0 if result["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
