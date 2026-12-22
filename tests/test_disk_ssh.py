"""Generic disk SSH tools, TrustCache and on-device idempotent staging."""
import hashlib
import re
import sys
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import bootchain_build, disk_ssh
from xr26_inspector.boot import validate_bundle
from xr26_inspector.config import load
from xr26_inspector.trustcache import missing_cdhashes


class StageRemote:
    def __init__(self):
        self.files = {}
        self.commands = []
        self.generated_keys = 0
        self.mounts = "/dev/md0 on / (apfs, local, read-only)\n/dev/disk1s9 on /mnt9 (apfs, local, journaled)\n"

    def run(self, command, data=None, timeout=60):
        self.commands.append(command)
        if command == "/sbin/mount":
            return self.mounts
        if command.startswith("[ -f "):
            target = command.split("[ -f ", 1)[1].split(" ]", 1)[0]
            return "YES" if target in self.files else "NO"
        if command.startswith("/bin/cat > "):
            self.files[command[len("/bin/cat > "):]] = data
            return ""
        if command.startswith("/usr/local/bin/dropbearkey -t rsa "):
            self.assert_or_raise("-f " + disk_ssh.HOST_KEY in command)
            self.generated_keys += 1
            self.files[disk_ssh.HOST_KEY] = b"unique-device-key-" + str(self.generated_keys).encode()
            return ""
        if command.startswith("/usr/local/bin/dropbearkey -y "):
            self.assert_or_raise(disk_ssh.HOST_KEY in self.files)
            return ""
        if command.startswith("/usr/sbin/mtree -e "):
            return ""
        return ""

    def assert_or_raise(self, condition):
        if not condition:
            raise AssertionError("Unexpected disk SSH device command")

    def run_bytes(self, command, timeout=60):
        self.commands.append(command)
        if not command.startswith("/bin/cat "):
            raise AssertionError(command)
        return self.files[command[len("/bin/cat "):]]


class DiskSSHTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.archive = disk_ssh.default_payload()

    def payloads(self):
        return disk_ssh.extract_payload(self.archive, self.root / "extracted")

    @unittest.skipUnless(sys.platform == "darwin", "Requires macOS codesign")
    def test_archive_extraction_is_pinned_and_never_installs_bundled_private_key(self):
        payloads = self.payloads()
        self.assertEqual(set(payloads), set(disk_ssh.BINARIES))
        self.assertFalse((self.root / "extracted/private/etc/dropbear/dropbear_rsa_host_key").exists())
        for path in payloads.values():
            self.assertEqual(path.stat().st_mode & 0o777, 0o755)
        tampered = self.root / "tampered.tar.gz"
        tampered.write_bytes(self.archive.read_bytes() + b"tampered")
        with self.assertRaisesRegex(ValueError, "pinned|Pinned"):
            disk_ssh.extract_payload(tampered, self.root / "should-not-exist")
        self.assertFalse((self.root / "should-not-exist").exists())

    @unittest.skipUnless(sys.platform == "darwin", "Requires macOS codesign")
    def test_actual_ssh_cdhashes_are_merged_into_disk_trustcache(self):
        payloads = self.payloads()
        empty = struct.pack("<I16sI", 2, b"\0" * 16, 0)
        stock = [self.root / f"stock-{index}.bin" for index in range(4)]
        for path in stock:
            path.write_bytes(empty)
        extra = b"\xff" * 20
        stock[0].write_bytes(struct.pack("<I16sI", 2, b"\0" * 16, 1) + extra + bytes((2, 0, 0, 0)))
        output = self.root / "tc/RestoreTrustCache.bin"
        output.parent.mkdir()
        with patch.object(bootchain_build, "pack_im4p", side_effect=lambda _, target, *__:
                          target.write_bytes(b"test IM4P")):
            report = bootchain_build._merge_v2(tuple(stock), payloads, output,
                                               self.root / "ipsw", self.root / "img4")
        self.assertEqual(report["entries"], 4)
        self.assertEqual(missing_cdhashes(output, payloads), [])
        self.assertIn(extra, output.read_bytes())

    @unittest.skipUnless(sys.platform == "darwin", "Requires macOS codesign")
    def test_staging_uses_current_public_key_and_generates_one_device_host_key(self):
        payloads = self.payloads()
        tc = self.root / "tc.bin"
        tc.write_bytes(b"fixture")
        remote = StageRemote()
        with patch.object(disk_ssh, "missing_cdhashes", return_value=[]), patch.object(
                disk_ssh, "rsa_authorized_key", return_value=b"ssh-rsa AAAAownfixture\n"), patch.object(
                disk_ssh, "get_cdhash", return_value=b"\x11" * 20), patch(
                "xr26_inspector.role_apply.verify_identity"):
            first = disk_ssh.stage(remote, 123, self.root / "key", payloads, tc)
            second = disk_ssh.stage(remote, 123, self.root / "key", payloads, tc)
        self.assertTrue(first["ready"])
        self.assertTrue(first["host_key_created"])
        self.assertFalse(second["host_key_created"])
        self.assertEqual(second["files_written"], [])
        self.assertEqual(remote.generated_keys, 1)
        self.assertEqual(remote.files[disk_ssh.AUTHORIZED_KEYS], b"ssh-rsa AAAAownfixture\n")
        self.assertEqual(remote.files[disk_ssh.HOST_KEY], b"unique-device-key-1")
        self.assertIn(b"/bin/sh\n", remote.files["/mnt9/private/etc/shells"])
        self.assertTrue(any(command.startswith("/usr/local/bin/dropbearkey -t rsa")
                            for command in remote.commands))
        self.assertFalse(any("host_key" in name for name in payloads))
        for name in disk_ssh.BINARIES:
            self.assertEqual(remote.files["/mnt9/" + name], payloads[name].read_bytes())

    @unittest.skipUnless(sys.platform == "darwin", "Requires macOS codesign")
    def test_staging_also_installs_source_built_data_receiver(self):
        payloads = self.payloads()
        receiver = self.root / "xr26_receive"
        receiver.write_bytes(b"signed receiver fixture")
        tc = self.root / "tc.bin"
        tc.write_bytes(b"fixture")
        remote = StageRemote()
        with patch.object(disk_ssh, "missing_cdhashes", return_value=[]), patch.object(
                disk_ssh, "rsa_authorized_key", return_value=b"ssh-rsa AAAAownfixture\n"), patch.object(
                disk_ssh, "get_cdhash", return_value=b"\x11" * 20), patch.object(
                disk_ssh.subprocess, "run"), patch("xr26_inspector.role_apply.verify_identity"):
            result = disk_ssh.stage(remote, 123, self.root / "key", payloads, tc,
                                    receiver=receiver)
        self.assertIn(disk_ssh.RECEIVER, result["files_written"])
        self.assertEqual(remote.files["/mnt9/" + disk_ssh.RECEIVER], receiver.read_bytes())

    @unittest.skipUnless(sys.platform == "darwin", "Requires macOS codesign")
    def test_mismatched_trustcache_or_mount_blocks_before_device_file_writes(self):
        payloads = self.payloads()
        tc = self.root / "tc.bin"
        tc.write_bytes(b"fixture")
        remote = StageRemote()
        with patch.object(disk_ssh, "missing_cdhashes", return_value=["usr/local/bin/dropbear"]), patch.object(
                disk_ssh, "get_cdhash", return_value=b"\x11" * 20):
            with self.assertRaisesRegex(ValueError, "TrustCache"):
                disk_ssh.stage(remote, 123, self.root / "key", payloads, tc)
        self.assertEqual(remote.commands, [])
        remote.mounts = "/dev/md0 on / (apfs, local, read-only)\n/dev/disk1s9 on /mnt9 (apfs, local, read-only)\n"
        with patch.object(disk_ssh, "missing_cdhashes", return_value=[]), patch.object(
                disk_ssh, "rsa_authorized_key", return_value=b"ssh-rsa AAAAownfixture\n"), patch.object(
                disk_ssh, "get_cdhash", return_value=b"\x11" * 20), patch(
                "xr26_inspector.role_apply.verify_identity"):
            with self.assertRaisesRegex(ValueError, "writable"):
                disk_ssh.stage(remote, 123, self.root / "key", payloads, tc)
        self.assertEqual(remote.files, {})

    @unittest.skipUnless(sys.platform == "darwin", "Requires macOS codesign")
    def test_symlink_target_is_rejected_before_overwriting(self):
        payloads = self.payloads()
        tc = self.root / "tc.bin"
        tc.write_bytes(b"fixture")
        remote = StageRemote()
        original = remote.run
        def run(command, *args, **kwargs):
            if command.startswith("for p in /mnt9/bin /mnt9/bin/sh"):
                raise RuntimeError("symlink target is unsafe")
            return original(command, *args, **kwargs)
        remote.run = run
        with patch.object(disk_ssh, "missing_cdhashes", return_value=[]), patch.object(
                disk_ssh, "rsa_authorized_key", return_value=b"ssh-rsa AAAAownfixture\n"), patch.object(
                disk_ssh, "get_cdhash", return_value=b"\x11" * 20), patch(
                "xr26_inspector.role_apply.verify_identity"):
            with self.assertRaisesRegex(RuntimeError, "symlink target"):
                disk_ssh.stage(remote, 123, self.root / "key", payloads, tc)
        self.assertEqual(remote.files, {})

    def test_refresh_updates_only_disk_tc_and_raw_bundle_without_firmware_scan(self):
        raw = self.root / "source-disk-bundle"
        raw.mkdir()
        (raw / "iBSS.raw").write_bytes(b"own ibss")
        (raw / "RestoreTrustCache.bin").write_bytes(b"old tc")
        (raw / "RestoreTrustCache.im4p").write_bytes(b"old im4p")
        bootchain_build._write_bundle(raw, "xr26-source-disk", {
            "boot_mode": "disk", "input_ipsw_sha256": {"xr": "a" * 64,
            "ipad": "b" * 64, "phone": "c" * 64}, "candidate_type": "test"})
        for name in ("phone/StaticTrustCache.raw", "ipad/Cryptex1_SystemTrustCache.raw",
                     "phone/Cryptex1_AppTrustCache.raw"):
            source = self.root / "stock-boot-inputs" / name
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_bytes(b"fixture stock tc")
        for name in ("ipsw", "img4"):
            (self.root / name).write_bytes(b"fixture tool")
        fake_payloads = {}
        for name in disk_ssh.BINARIES:
            path = self.root / "source-disk-ssh" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
            fake_payloads[name] = path
        def merge(_sources, signed, output, *_):
            self.assertEqual(set(fake_payloads).issubset(signed), True)
            self.assertEqual(_sources[0], raw / "RestoreTrustCache.bin")
            output.write_bytes(b"new tc")
            output.with_suffix(".im4p").write_bytes(b"new im4p")
            return {"entries": 123}
        with patch.object(disk_ssh, "extract_payload", return_value=fake_payloads), patch.object(
                bootchain_build, "_merge_v2", side_effect=merge), patch(
                "xr26_inspector.workflow.built_inputs", return_value={}), patch(
                "xr26_inspector.workflow.overlay_inputs", return_value={}), patch.object(
                disk_ssh, "missing_cdhashes", side_effect=lambda path, _: [] if path.read_bytes() == b"new tc" else ["missing"]):
            result = disk_ssh.refresh_existing_disk_candidate(self.root,
                self.root / "ipsw", self.root / "img4")
        self.assertTrue(result["ticket_refresh_required"])
        self.assertTrue(result["firmware_images_unchanged"])
        self.assertEqual((raw / "RestoreTrustCache.bin").read_bytes(), b"new tc")
        self.assertEqual((self.root / "source-disk-tc/RestoreTrustCache.bin").read_bytes(), b"new tc")
        self.assertEqual((raw / "iBSS.raw").read_bytes(), b"own ibss")
        self.assertEqual(validate_bundle(raw), (raw / "boot.sh").resolve())
        self.assertEqual(load(raw / "readback.json")["input_ipsw_sha256"]["xr"], "a" * 64)
        self.assertFalse((self.root / ".source-disk-bundle-before-ssh-refresh").exists())
        self.assertEqual(load(raw / "candidate.json")["source_bundle"], str(raw.resolve()))
        with patch.object(disk_ssh, "extract_payload", return_value=fake_payloads), patch.object(
                disk_ssh, "missing_cdhashes", return_value=[]), patch.object(
                bootchain_build, "_merge_v2", side_effect=AssertionError("Do not regenerate an unchanged TC")):
            reused = disk_ssh.refresh_existing_disk_candidate(self.root,
                self.root / "ipsw", self.root / "img4")
        self.assertTrue(reused["reused"])

        extra = self.root / "keybagd.patched"
        extra.write_bytes(b"signed keybagd fixture")
        def merge_with_keybagd(_sources, signed, output, *_):
            self.assertEqual(signed["keybagd.patched"], extra)
            output.write_bytes(b"newer tc")
            output.with_suffix(".im4p").write_bytes(b"newer im4p")
            return {"entries": 125}
        with patch.object(disk_ssh, "extract_payload", return_value=fake_payloads), patch.object(
                disk_ssh.subprocess, "run"), patch.object(
                bootchain_build, "_merge_v2", side_effect=merge_with_keybagd), patch(
                "xr26_inspector.workflow.built_inputs", return_value={}), patch(
                "xr26_inspector.workflow.overlay_inputs", return_value={}), patch.object(
                disk_ssh, "missing_cdhashes", side_effect=lambda path, _: [] if path.read_bytes() == b"newer tc" else ["keybagd.patched"]):
            updated = disk_ssh.refresh_existing_disk_candidate(self.root,
                self.root / "ipsw", self.root / "img4",
                additional_binaries={"keybagd.patched": extra})
        self.assertFalse(updated["reused"])
        self.assertEqual((raw / "RestoreTrustCache.bin").read_bytes(), b"newer tc")

    def test_failed_refresh_keeps_original_raw_bundle_valid(self):
        raw = self.root / "source-disk-bundle"
        raw.mkdir()
        (raw / "iBSS.raw").write_bytes(b"own ibss")
        (raw / "RestoreTrustCache.bin").write_bytes(b"old tc")
        (raw / "RestoreTrustCache.im4p").write_bytes(b"old im4p")
        bootchain_build._write_bundle(raw, "xr26-source-disk", {
            "boot_mode": "disk", "input_ipsw_sha256": {"xr": "a" * 64}})
        old = (raw / "readback.json").read_bytes()
        for name in ("phone/StaticTrustCache.raw", "ipad/Cryptex1_SystemTrustCache.raw",
                     "phone/Cryptex1_AppTrustCache.raw"):
            path = self.root / "stock-boot-inputs" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"stock fixture")
        for name in ("ipsw", "img4"):
            (self.root / name).write_bytes(b"tool fixture")
        fake_payloads = {}
        for name in disk_ssh.BINARIES:
            path = self.root / "source-disk-ssh" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
            fake_payloads[name] = path
        with patch.object(disk_ssh, "extract_payload", return_value=fake_payloads), patch.object(
                disk_ssh, "missing_cdhashes", return_value=["missing"]), patch(
                "xr26_inspector.workflow.built_inputs", return_value={}), patch(
                "xr26_inspector.workflow.overlay_inputs", return_value={}), patch.object(
                bootchain_build, "_merge_v2", side_effect=RuntimeError("packing failed")):
            with self.assertRaisesRegex(RuntimeError, "packing failed"):
                disk_ssh.refresh_existing_disk_candidate(self.root, self.root / "ipsw", self.root / "img4")
        self.assertEqual((raw / "readback.json").read_bytes(), old)
        self.assertEqual((raw / "RestoreTrustCache.bin").read_bytes(), b"old tc")
        self.assertEqual(validate_bundle(raw), (raw / "boot.sh").resolve())
        self.assertFalse((self.root / ".source-disk-bundle-before-ssh-refresh").exists())


if __name__ == "__main__":
    unittest.main()
