"""Device-independent checks for the signed app-registration launchd cache."""
from __future__ import annotations

import hashlib
import plistlib
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import launchd_app_repair as repair


class FakeRemote:
    def __init__(self, cache: bytes, signature: bytes):
        self.files = {repair.CACHE: cache, repair.SIGNATURE: signature}
        self.commands: list[str] = []

    def run(self, command: str, data: bytes | None = None, timeout: int = 60) -> str:
        self.commands.append(command)
        if command == "/sbin/mount":
            return "/dev/md0 on / (apfs, read-only)\n/dev/disk1s9 on /mnt9 (apfs, local)\n"
        if command.startswith("if [ -L "):
            path = command.split("[ -L ", 1)[1].split(" ]", 1)[0]
            return "FILE\n" if path in self.files else "ABSENT\n"
        if command.startswith("/bin/cat > "):
            self.files[command.removeprefix("/bin/cat > ")] = data or b""
            return ""
        if command.startswith("/bin/mv "):
            _, src, dest = command.split()
            self.files[dest] = self.files.pop(src)
            return ""
        if command.startswith("/usr/sbin/mtree ") or command == f"[ -d {repair.PARENT} ] && [ ! -L {repair.PARENT} ]":
            return ""
        raise AssertionError(command)

    def run_bytes(self, command: str, timeout: int = 60) -> bytes:
        if not command.startswith("/bin/cat "):
            raise AssertionError(command)
        return self.files[command.removeprefix("/bin/cat ")]


@unittest.skipUnless(sys.platform == "darwin", "Requires macOS codesign")
class LaunchdAppRepairTests(unittest.TestCase):
    def fixture(self, root: Path) -> tuple[Path, Path, dict, Path]:
        mounted = root / "mounted"
        source = mounted / "System/Library/xpc/launchd.plist"
        source.parent.mkdir(parents=True)
        jobs = {f"/System/Library/LaunchDaemons/com.apple.fixture{i}.plist":
                {"Label": f"com.apple.fixture{i}"} for i in range(repair.STOCK_JOB_COUNT)}
        original = {"VersionNumber": 7, "LaunchDaemons": jobs,
                    "SystemLibraryTreeState": {"test": "preserved"}}
        source.write_bytes(plistlib.dumps(original, fmt=plistlib.FMT_BINARY, sort_keys=False))
        signature = source.with_suffix(".plist.sig")
        subprocess.run(["codesign", "-s", "-", "-f", "-o", "runtime",
                        "--runtime-version", "11.0.0", "-P", "4096", "-D",
                        str(signature), str(source)], check=True, capture_output=True)
        ipsw = root / "phone.ipsw"
        ipsw.write_bytes(b"fixture IPSW")
        return source, signature, original, ipsw

    def build(self, root: Path) -> tuple[Path, Path, dict, dict]:
        source, signature, original, ipsw = self.fixture(root)
        with patch.object(repair, "SOURCE_CACHE_SHA256", hashlib.sha256(source.read_bytes()).hexdigest()), patch.object(
                repair, "SOURCE_SIG_SHA256", hashlib.sha256(signature.read_bytes()).hexdigest()), patch.object(
                repair, "verify_mounted_phone_os", return_value={"manifest_sha384_verified": True}):
            report = repair.build(root / "mounted", ipsw, root / "output")
        return source, signature, original, report

    def test_build_preserves_every_stock_job_and_verifies_detached_pages(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, signature, original, report = self.build(root)
            candidate = plistlib.loads((root / "output/launchd.plist").read_bytes())
            self.assertEqual(len(candidate["LaunchDaemons"]), repair.STOCK_JOB_COUNT + 1)
            self.assertEqual(candidate["LaunchDaemons"][repair.JOB_KEY], repair.JOB)
            for key, value in original["LaunchDaemons"].items():
                self.assertEqual(candidate["LaunchDaemons"][key], value)
            self.assertEqual(candidate["SystemLibraryTreeState"], original["SystemLibraryTreeState"])
            self.assertEqual(report["candidate"]["pages_verified"],
                             (report["candidate"]["cache_bytes"] + 4095) // 4096)
            self.assertEqual(set(report["candidate"]["cdhashes"]), {"sha1", "sha256"})
            self.assertEqual(source.read_bytes(), plistlib.dumps(original, fmt=plistlib.FMT_BINARY, sort_keys=False))
            self.assertTrue(signature.is_file())
            changed = bytearray((root / "output/launchd.plist").read_bytes())
            changed[4096] ^= 1
            with self.assertRaisesRegex(ValueError, "page hash differs"):
                repair._signature_hashes(bytes(changed), (root / "output/launchd.plist.sig").read_bytes())

    def test_trustcache_merge_keeps_existing_entries_and_both_hash_types(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            *_, report = self.build(root)
            old_hash = b"\x42" * 20
            source = root / "old.tc"
            source.write_bytes(struct.pack("<I16sI", 2, b"\0" * 16, 1)
                               + old_hash + bytes((2, 0, 0, 0)))
            target = root / "merged.tc"
            result = repair.merge_trustcache(source, target, report)
            self.assertEqual(result["entries"], 3)
            raw = target.read_bytes()
            self.assertIn(old_hash + bytes((2, 0, 0, 0)), raw)
            self.assertIn(bytes.fromhex(report["candidate"]["cdhashes"]["sha1"])
                          + bytes((1, 0, 0, 0)), raw)
            self.assertIn(bytes.fromhex(report["candidate"]["cdhashes"]["sha256"])
                          + bytes((2, 0, 0, 0)), raw)
            self.assertEqual(repair.merge_trustcache(source, target, report)["reused"], True)

    def test_stage_requires_exact_stock_then_preserves_backup_and_reuses(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, signature, original, report = self.build(root)
            old_cache = source.read_bytes()
            old_signature = signature.read_bytes()
            fake = FakeRemote(old_cache, old_signature)
            source_tc = root / "empty.tc"
            source_tc.write_bytes(struct.pack("<I16sI", 2, b"\0" * 16, 0))
            tc = root / "trusted.tc"
            repair.merge_trustcache(source_tc, tc, report)
            with patch.object(repair, "SOURCE_CACHE_SHA256", hashlib.sha256(old_cache).hexdigest()), patch.object(
                    repair, "SOURCE_SIG_SHA256", hashlib.sha256(old_signature).hexdigest()), patch.object(
                    repair, "verify_identity"), patch.object(
                    repair, "_layout", return_value=({"XR26-System": repair.SYSTEM_DEVICE}, {})):
                first = repair.stage(fake, 123, root / "output", tc, execute=True)
                second = repair.stage(fake, 123, root / "output", tc, execute=True)
            self.assertTrue(first["device_write_performed"])
            self.assertFalse(second["device_write_performed"])
            self.assertEqual(fake.files[repair.CACHE + repair.BACKUP_SUFFIX], old_cache)
            self.assertEqual(fake.files[repair.SIGNATURE + repair.BACKUP_SUFFIX], old_signature)
            self.assertEqual(fake.files[repair.CACHE], (root / "output/launchd.plist").read_bytes())

    def test_unknown_installed_cache_is_preserved_before_any_write(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, signature, _, report = self.build(root)
            fake = FakeRemote(b"unknown cache", signature.read_bytes())
            source_tc = root / "empty.tc"
            source_tc.write_bytes(struct.pack("<I16sI", 2, b"\0" * 16, 0))
            tc = root / "trusted.tc"
            repair.merge_trustcache(source_tc, tc, report)
            with patch.object(repair, "SOURCE_CACHE_SHA256", hashlib.sha256(source.read_bytes()).hexdigest()), patch.object(
                    repair, "SOURCE_SIG_SHA256", hashlib.sha256(signature.read_bytes()).hexdigest()), patch.object(
                    repair, "verify_identity"), patch.object(
                    repair, "_layout", return_value=({"XR26-System": repair.SYSTEM_DEVICE}, {})):
                with self.assertRaisesRegex(ValueError, "differs; preserved"):
                    repair.stage(fake, 123, root / "output", tc, execute=True)
            self.assertFalse(any(command.startswith("/bin/cat > ") for command in fake.commands))


if __name__ == "__main__":
    unittest.main()
