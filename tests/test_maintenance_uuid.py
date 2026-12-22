"""Mocked host-toolchain checks for maintenance Mach-O UUID retention."""
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import ramdisk_build


class MaintenanceUUIDTests(unittest.TestCase):
    def _build_case(self, commands, *, succeeds):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "xrdiag.c"
            source.write_text("int main(void) { return 0; }")
            entitlements = root / "entitlements.plist"
            entitlements.write_bytes(plistlib.dumps({"platform-application": True}))
            ldid = root / "ldid"
            ldid.touch()
            output = root / "xrdiag"
            output.write_bytes(b"previous artifact")
            calls = []

            def run(command, **kwargs):
                calls.append(command)
                if command[0] == "xcrun":
                    Path(command[-1]).write_bytes(b"new artifact")

            def check_output(command, **kwargs):
                if command[0] == "xcrun":
                    return "/sdk\n"
                if command[0] == str(ldid):
                    return entitlements.read_bytes()
                if command[0] == "lipo":
                    return "arm64\n"
                if command[:2] == ["otool", "-l"]:
                    return commands
                raise AssertionError(command)

            with patch.object(ramdisk_build.shutil, "which", return_value=str(ldid)), \
                 patch.object(ramdisk_build.subprocess, "run", side_effect=run), \
                 patch.object(ramdisk_build.subprocess, "check_output", side_effect=check_output):
                if succeeds:
                    ramdisk_build._build_service(source, entitlements, output)
                    self.assertEqual(output.read_bytes(), b"new artifact")
                else:
                    with self.assertRaisesRegex(ValueError, "LC_UUID"):
                        ramdisk_build._build_service(source, entitlements, output)
                    self.assertEqual(output.read_bytes(), b"previous artifact")
            self.assertNotIn("-Wl,-no_uuid", calls[0])
            self.assertFalse(output.with_name("xrdiag.building").exists())

    def test_single_uuid_is_accepted(self):
        self._build_case("Load command 0\n      cmd LC_UUID\n", succeeds=True)

    def test_missing_uuid_keeps_previous_artifact(self):
        self._build_case("Load command 0\n      cmd LC_MAIN\n", succeeds=False)

    def test_duplicate_uuid_is_rejected(self):
        self._build_case("      cmd LC_UUID\n      cmd LC_UUID\n", succeeds=False)
