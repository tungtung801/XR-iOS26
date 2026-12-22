"""Exercise the real file transfer protocol with local sh processes as SSH."""
import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector.system_deploy import USBRemote


class TransferResumeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.data = bytes(range(256)) * 1024
        self.source = root / "source.dmg"
        self.source.write_bytes(self.data)
        self.target = root / "staged/image.dmg"
        self.target.parent.mkdir()
        self.partial = Path(str(self.target) + ".partial")
        self.commands = []
        self.remote = object.__new__(USBRemote)
        self.remote.options = []
        original_popen = subprocess.Popen

        def local_ssh(command, **kwargs):
            if command[0] == "ssh":
                self.commands.append(command[-1])
                command = ["/bin/sh", "-c", command[-1]]
            return original_popen(command, **kwargs)

        patcher = patch("xr26_inspector.system_deploy.subprocess.Popen", side_effect=local_ssh)
        patcher.start()
        self.addCleanup(patcher.stop)

    def transfer(self):
        self.remote.upload_verified(self.source, str(self.target), hashlib.sha384(self.data).hexdigest())

    def writes(self):
        return [cmd for cmd in self.commands if cmd.startswith("/bin/cat >")]

    def test_resume_verifies_prefix_and_only_appends_missing_bytes(self):
        prefix = self.data[:4097]
        self.partial.write_bytes(prefix)
        self.transfer()
        self.assertEqual(self.target.read_bytes(), self.data)
        self.assertEqual(len(self.writes()), 1)
        self.assertIn("/bin/cat >>", self.writes()[0])
        self.assertFalse(self.partial.exists())

    def test_completed_staged_image_is_reused_without_upload(self):
        self.target.write_bytes(self.data)
        self.transfer()
        self.assertEqual(self.writes(), [])
        self.assertEqual(self.target.read_bytes(), self.data)

    def test_complete_partial_is_verified_and_renamed_without_upload(self):
        self.partial.write_bytes(self.data)
        self.transfer()
        self.assertEqual(self.writes(), [])
        self.assertEqual(self.target.read_bytes(), self.data)

    def test_corrupt_prefix_is_preserved_and_never_appended(self):
        self.partial.write_bytes(b"wrong-prefix")
        with self.assertRaisesRegex(ValueError, "source prefix"):
            self.transfer()
        self.assertEqual(self.writes(), [])
        self.assertEqual(self.partial.read_bytes(), b"wrong-prefix")
        self.assertFalse(self.target.exists())

    def test_corrupt_staged_image_is_not_treated_as_complete(self):
        self.target.write_bytes(b"wrong-image")
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.transfer()
        self.assertEqual(self.writes(), [])
        self.assertEqual(self.target.read_bytes(), b"wrong-image")

    def test_new_transfer_uploads_and_verifies_before_renaming(self):
        self.transfer()
        self.assertEqual(self.target.read_bytes(), self.data)
        self.assertEqual(len(self.writes()), 1)
        self.assertNotIn(">>", self.writes()[0])

    @unittest.skipUnless(sys.platform == "darwin", "Requires macOS /usr/sbin/mtree")
    def test_fast_resume_reuses_complete_image_without_reading_bytes(self):
        self.remote.verify_transfers = False
        self.target.write_bytes(self.data)
        with patch.object(self.remote, "_read_image_hash", side_effect=AssertionError("No full readback")):
            self.transfer()
        self.assertEqual(self.writes(), [])
        self.assertFalse(any(cmd.startswith("/bin/cat ") for cmd in self.commands))

    @unittest.skipUnless(sys.platform == "darwin", "Requires macOS /usr/sbin/mtree")
    def test_fast_resume_counts_partial_using_mtree_and_appends_without_readback(self):
        self.remote.verify_transfers = False
        self.partial.write_bytes(self.data[:4097])
        with patch.object(self.remote, "_read_image_hash", side_effect=AssertionError("No full readback")):
            self.transfer()
        self.assertEqual(self.target.read_bytes(), self.data)
        self.assertEqual(len(self.writes()), 1)
        self.assertIn(">>", self.writes()[0])

    @unittest.skipUnless(sys.platform == "darwin", "Requires macOS /usr/sbin/mtree")
    def test_fast_transfer_still_rejects_wrong_size(self):
        self.remote.verify_transfers = False
        self.target.write_bytes(b"short")
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.transfer()
        self.assertEqual(self.writes(), [])
