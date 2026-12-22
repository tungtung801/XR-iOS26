"""Regression checks for role-helper UUID compatibility and identity failures."""
import hashlib
import plistlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from xr26_inspector import role_helper_build, volume_check


class RoleHelperUUIDTests(unittest.TestCase):
    def _build_case(self, commands, succeeds):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "xr26_roleblock.c"
            source.write_text("int main(void) { return 0; }")
            entitlements = root / "xr26_roleblock.entitlements.plist"
            entitlements.write_bytes(plistlib.dumps({"platform-application": True}))
            ldid = root / "ldid"
            ldid.touch()
            output_dir = root / "out"
            output_dir.mkdir()
            output = output_dir / "xr26_roleblock"
            output.write_bytes(b"legacy artifact")
            old = {"inputs": {str(p.resolve()): hashlib.sha256(p.read_bytes()).hexdigest()
                              for p in (source, entitlements)},
                   "sdk": "/sdk", "clang": "clang", "sha256": hashlib.sha256(output.read_bytes()).hexdigest()}
            calls = []

            def run(command, **kwargs):
                calls.append(command)
                if command[0] == "xcrun":
                    Path(command[-1]).write_bytes(b"new artifact")

            def check_output(command, **kwargs):
                if command[0] == "xcrun":
                    return "clang\n" if "--version" in command else "/sdk\n"
                if command[0] == str(ldid):
                    return entitlements.read_bytes()
                if command[0] == "lipo":
                    return "arm64\n"
                if command[:2] == ["otool", "-l"]:
                    return commands
                raise AssertionError(command)

            with patch.object(role_helper_build.shutil, "which", return_value=str(ldid)), \
                 patch.object(role_helper_build.subprocess, "run", side_effect=run), \
                 patch.object(role_helper_build.subprocess, "check_output", side_effect=check_output), \
                 patch.object(role_helper_build, "load", return_value=old):
                if succeeds:
                    report = role_helper_build.build_helper(root, output_dir)
                    self.assertFalse(report["reused"])
                    self.assertIn(str(Path(role_helper_build.__file__).resolve()), report["inputs"])
                    self.assertEqual(output.read_bytes(), b"new artifact")
                else:
                    with self.assertRaisesRegex(ValueError, "LC_UUID"):
                        role_helper_build.build_helper(root, output_dir)
                    self.assertEqual(output.read_bytes(), b"legacy artifact")
            self.assertTrue(calls, "legacy build report must not bypass new validation")
            self.assertNotIn("-Wl,-no_uuid", calls[0])
            self.assertFalse(output.with_name("xr26_roleblock.building").exists())

    def test_legacy_cached_helper_is_rebuilt_with_uuid(self):
        self._build_case("      cmd LC_UUID\n", True)

    def test_missing_uuid_rejected(self):
        self._build_case("      cmd LC_MAIN\n", False)

    def test_duplicate_uuid_rejected(self):
        self._build_case("      cmd LC_UUID\n      cmd LC_UUID\n", False)

    def test_identity_error_retains_stderr_and_stops_inspection(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / "key"
            key.touch()
            proxy = Mock()
            responses = [subprocess.CompletedProcess([], 0, "/dev/disk1s1:System\n", ""),
                         subprocess.CompletedProcess([], 255, "", "example identity failure")]
            with patch.object(volume_check, "select_usbmux_device", return_value="XR26-RAM-DIAG"), \
                 patch.object(volume_check.subprocess, "Popen", return_value=proxy), \
                 patch.object(volume_check.subprocess, "run", side_effect=responses) as run, \
                 patch.object(volume_check, "assess") as assess:
                with self.assertRaisesRegex(RuntimeError, "255.*example identity failure"):
                    volume_check.inspect(key)
                self.assertEqual(run.call_count, 2)
                assess.assert_not_called()
                proxy.terminate.assert_called_once()
