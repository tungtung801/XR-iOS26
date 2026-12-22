import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import overlays_build


class MountUUIDTests(unittest.TestCase):
    def test_missing_and_duplicate_uuid_rejected(self):
        for output in ("cmd LC_SEGMENT_64\n", "cmd LC_UUID\ncmd LC_UUID\n"):
            with patch.object(overlays_build.subprocess, "check_output", return_value=output):
                with self.assertRaisesRegex(ValueError, "exactly one LC_UUID"):
                    overlays_build.require_uuid(Path("mount"))

    def test_exactly_one_uuid_accepted(self):
        with patch.object(overlays_build.subprocess, "check_output",
                          return_value="  cmd LC_UUID\n  cmdsize 24\n"):
            overlays_build.require_uuid(Path("mount"))

    def test_mount_compiler_no_longer_suppresses_uuid(self):
        with patch.object(overlays_build.subprocess, "run") as run, \
                patch.object(overlays_build, "resign_with_entitlements"), \
                patch.object(overlays_build, "_entitlements", return_value={}), \
                patch.object(overlays_build, "require_uuid") as check:
            overlays_build.compile_mount(Path("mount.c"), Path("stock"), Path("built"), "SDK")
            self.assertNotIn("-Wl,-no_uuid", run.call_args_list[0].args[0])
            check.assert_called_once_with(Path("built"))
