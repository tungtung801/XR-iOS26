"""Clean installation baseline reads only the native System version metadata."""
import plistlib
import unittest
from unittest.mock import Mock, patch

from xr26_inspector import activation_records


class CleanActivationBaselineTests(unittest.TestCase):
    def test_system_only_read_and_cleanup(self):
        remote = Mock()
        remote.run.return_value = "/dev/md0 on / (apfs, read-only)"
        remote.run_bytes.return_value = plistlib.dumps({"ProductVersion": "18.7.12", "ProductBuildVersion": "22H390"})
        with patch.object(activation_records, "verify_identity") as verify, \
             patch.object(activation_records.system_deploy, "_layout", return_value=({"System": "/dev/disk1s1", "Data": "/dev/disk1s2"}, {})), \
             patch.object(activation_records, "_mount", return_value=True) as mount, \
             patch.object(activation_records, "_unmount") as unmount:
            report = activation_records.verify_native_system_only(remote, 123)
        verify.assert_called_once_with(remote, 123)
        mount.assert_called_once_with(remote, "/dev/disk1s1", "/mnt1", readonly=True)
        remote.run_bytes.assert_called_once_with("/bin/cat /mnt1/System/Library/CoreServices/SystemVersion.plist")
        unmount.assert_called_once_with(remote, "/mnt1")
        self.assertFalse(report["native_data_accessed"])
        self.assertEqual(report["existing_xr26_volumes"], [])

    def test_wrong_native_build_is_rejected_and_system_unmounted(self):
        remote = Mock()
        remote.run.return_value = "/dev/md0 on / (apfs, read-only)"
        remote.run_bytes.return_value = plistlib.dumps({"ProductVersion": "18.7.12", "ProductBuildVersion": "wrong"})
        with patch.object(activation_records, "verify_identity"), \
             patch.object(activation_records.system_deploy, "_layout", return_value=({"System": "/dev/disk1s1", "Data": "/dev/disk1s2"}, {})), \
             patch.object(activation_records, "_mount", return_value=True), \
             patch.object(activation_records, "_unmount") as unmount:
            with self.assertRaisesRegex(ValueError, "22H390"):
                activation_records.verify_native_system_only(remote, 123)
            unmount.assert_called_once_with(remote, "/mnt1")

    def test_existing_native_data_mount_blocks_clean_preflight(self):
        remote = Mock()
        remote.run.return_value = "/dev/disk1s2 on /mnt2 (apfs, read-only)"
        with patch.object(activation_records, "verify_identity"), \
             patch.object(activation_records.system_deploy, "_layout", return_value=({"System": "/dev/disk1s1", "Data": "/dev/disk1s2"}, {})), \
             patch.object(activation_records, "_mount") as mount:
            with self.assertRaisesRegex(ValueError, "already mounted"):
                activation_records.verify_native_system_only(remote, 123)
            mount.assert_not_called()
            remote.run_bytes.assert_not_called()
