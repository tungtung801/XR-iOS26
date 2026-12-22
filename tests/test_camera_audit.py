import plistlib
import unittest
from unittest.mock import Mock, patch

from xr26_inspector import camera_audit as audit


class CameraAuditTests(unittest.TestCase):
    def test_read_regular_file(self):
        remote = Mock()
        remote.run.return_value = "present\n"
        remote._remote_image_size.return_value = 3
        remote.run_bytes.return_value = b"abc"
        self.assertEqual(audit.read_file(remote, "/mnt9", "System/Library/a"), (b"abc", "present"))
        command = remote.run.call_args.args[0]
        self.assertIn("[ ! -L /mnt9/System ]", command)
        remote.run_bytes.assert_called_once_with("/bin/cat /mnt9/System/Library/a", timeout=180)

    def test_read_rejects_traversal_and_data(self):
        remote = Mock()
        for mount, rel in (("/mnt10", "file"), ("/mnt9", "../file"), ("/mnt9", "/file")):
            with self.assertRaises(ValueError):
                audit.read_file(remote, mount, rel)
        remote.run.assert_not_called()

    def test_read_does_not_follow_links_or_read_large_files(self):
        remote = Mock()
        remote.run.side_effect = ["linked", "missing", "present"]
        remote._remote_image_size.return_value = audit.MAX_BYTES + 1
        for status in ("linked", "missing", "size_limit"):
            self.assertEqual(audit.read_file(remote, "/mnt9", "System/file"), (None, status))
        remote.run_bytes.assert_not_called()

    def test_fixed_root_markers_do_not_scan_entire_volume(self):
        remote = Mock()
        remote.run.return_value = "present"
        remote.run_bytes.return_value = b"a" * 96
        self.assertEqual(audit.read_file(remote, "/mnt11", "active", limit=4096),
                         (b"a" * 96, "present"))
        remote._remote_image_size.assert_not_called()
        remote.run_bytes.assert_called_once_with("/bin/cat /mnt11/active", timeout=20)

    def test_truncated_read_fails(self):
        remote = Mock()
        remote.run.return_value = "present"
        remote._remote_image_size.return_value = 4
        remote.run_bytes.return_value = b"abc"
        with self.assertRaises(ValueError):
            audit.read_file(remote, "/mnt9", "System/file")

    @patch("xr26_inspector.camera_audit.read_file")
    def test_comparisons_only_report_metadata_and_match(self, read):
        def fixture(remote, mount, rel, **kw):
            if rel == "active":
                return b"a" * 96, "present"
            if rel.endswith(".plist"):
                obj = {"fixture": "different" if "D79" in rel else "original"}
                return plistlib.dumps(obj), "present"
            return b"generic firmware", "present"
        read.side_effect = fixture
        rows = audit.inspect_resources(Mock())
        self.assertEqual(len(rows), 6)
        self.assertEqual(sum(row["matches_native"] is True for row in rows), 4)
        self.assertFalse(rows[1]["matches_native"])
        self.assertTrue(rows[1]["installed_valid_dictionary_plist"])
        self.assertNotIn("fixture", str(rows))
        self.assertNotIn("a" * 96, str(rows))

    @patch("xr26_inspector.camera_audit.read_file")
    def test_invalid_active_reference_is_rejected(self, read):
        read.return_value = b"../not-a-preboot-hash", "present"
        with self.assertRaises(ValueError):
            audit.inspect_resources(Mock())

    @patch("xr26_inspector.camera_audit.system_deploy.ensure_mounted")
    def test_unmount_if_inspection_fails(self, mount):
        remote = Mock()
        remote.run.side_effect = ["/dev/disk1s1 on /mnt1 (apfs, read-only)", ""]
        with self.assertRaisesRegex(ValueError, "fixture"):
            with audit.mounted_ro(remote, "/dev/disk1s1", "/mnt1"):
                raise ValueError("fixture")
        mount.assert_called_once_with(remote, "/dev/disk1s1", "/mnt1", readonly=True)
        remote.run.assert_called_with("/usr/local/bin/xr26_fastcopy --umount /mnt1", timeout=120)

    @patch("xr26_inspector.camera_audit.system_deploy.ensure_mounted")
    def test_wrong_mount_flags_stop_inspection(self, mount):
        remote = Mock()
        remote.run.side_effect = ["/dev/disk1s1 on /mnt1 (apfs, local)", ""]
        with self.assertRaises(ValueError):
            with audit.mounted_ro(remote, "/dev/disk1s1", "/mnt1"):
                self.fail("Writable mount was accepted")
        remote.run.assert_called_with("/usr/local/bin/xr26_fastcopy --umount /mnt1", timeout=120)
