import hashlib
import io
import json
from pathlib import Path
import tempfile
import subprocess
import shlex
import unittest
from unittest.mock import Mock, patch

from xr26_inspector import hardware_audit as audit


class HardwareAuditTests(unittest.TestCase):
    def test_manifest_restricts_paths(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            stage = root / 'h11_stage'
            stage.mkdir()
            manifest = stage / 'manifest.json'
            gpu = 'System/Library/Extensions/AGXMetalA12.bundle/foo'
            pearl = 'System/Library/Pearl/DCNKernels/DCNKernels_H11_iPad.bin'
            manifest.write_text(json.dumps({'files': [[gpu, 1], [pearl, 1]]}))
            rows = audit.manifest_checks(root)
            self.assertIn(('gpu', gpu, 'f', None, 1), rows)
            self.assertNotIn(pearl, [r[1] for r in rows])
            manifest.write_text(json.dumps({'files': [[gpu + '/../secret', 1]]}))
            with self.assertRaises(ValueError):
                audit.manifest_checks(root)

    def test_inventory_batches_and_reports_missing(self):
        checks = [('gpu', 'System/file' + str(i), 'f', None, 1) for i in range(25)]
        remote = Mock()
        remote.run.side_effect = ['present\n'*24, 'missing\n']
        rows = audit.inventory(remote, checks)
        self.assertEqual(remote.run.call_count, 2)
        self.assertEqual(rows[-1]['status'], 'missing')
        remote.run_bytes.assert_not_called()

    def test_shell_inventory_does_not_follow_linked_parents(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "System").mkdir()
            (root / "System/file,1").write_bytes(b"x")
            (root / "System/linked").symlink_to(root / "System", target_is_directory=True)

            class LocalRemote:
                def run(self, command, timeout):
                    command = command.replace('p="/mnt9"', "p=" + shlex.quote(d))
                    return subprocess.check_output(["sh", "-c", command], text=True, timeout=timeout)

            checks = [("gpu", "System/file,1", "f", None, 1),
                      ("gpu", "System/linked/file,1", "f", None, 1),
                      ("gpu", "System/nope", "f", None, 1)]
            rows = audit.inventory(LocalRemote(), checks)
            self.assertEqual([row["status"] for row in rows],
                             ["present", "linked", "missing"])

    def test_hash_mismatch_and_link(self):
        remote = Mock()
        remote.run.return_value = 'present\nlinked\n'
        remote.run_bytes.return_value = b'other'
        remote._remote_image_size.return_value = 5
        digest = hashlib.sha256(b'hello').hexdigest()
        checks = [('gpu', 'System/file', 'f', digest, 5), ('gpu', 'System/link', 'f', digest, 5)]
        rows = audit.inventory(remote, checks, verify_hashes=True)
        self.assertEqual([r['status'] for r in rows], ['hash_mismatch', 'linked'])
        remote.run_bytes.assert_called_once()

    @staticmethod
    def _hash_row(name, data):
        return ("gpu", "System/Library/" + name, "f", hashlib.sha256(data).hexdigest(), len(data))

    def test_batched_hashes_preserve_individual_boundaries(self):
        checks = [self._hash_row("a", b"abc"), self._hash_row("b", b"defg"),
                  self._hash_row("empty", b"")]
        remote = Mock()
        remote.run.side_effect = ["present\n" * 3, "\nXR26_MTREE_RC=0\n"]
        remote.run_bytes.return_value = b"abcdefg"
        rows = audit.inventory(remote, checks, verify_hashes=True, batch_hashes=True)
        self.assertEqual([r["status"] for r in rows], ["hash_match"] * 3)
        self.assertEqual(remote.run.call_count, 2)
        command, spec = remote.run.call_args.args
        self.assertIn("/usr/sbin/mtree -e -p /mnt9/System/Library", command)
        self.assertNotIn("-U", command)
        self.assertIn(b"a type=file size=3", spec)
        self.assertIn(b"b type=file size=4", spec)
        remote.run_bytes.assert_called_once_with(
            "/bin/cat /mnt9/System/Library/a /mnt9/System/Library/b /mnt9/System/Library/empty",
            timeout=180)
        remote._remote_image_size.assert_not_called()

    def test_batched_hashes_isolate_corrupted_file(self):
        remote = Mock()
        remote.run.side_effect = ["present\n" * 2, "\nXR26_MTREE_RC=0\n"]
        remote.run_bytes.return_value = b"abcBAD"
        rows = audit.inventory(remote, [self._hash_row("a", b"abc"), self._hash_row("b", b"def")],
                               verify_hashes=True, batch_hashes=True)
        self.assertEqual([r["status"] for r in rows], ["hash_match", "hash_mismatch"])

    def test_batched_size_mismatch_isolated_without_reading_wrong_size(self):
        remote = Mock()
        remote.run.side_effect = ["present\n" * 2,
                                  "b changed\n\nXR26_MTREE_RC=2\n",
                                  "\nXR26_MTREE_RC=0\n",
                                  "b changed\n\nXR26_MTREE_RC=2\n"]
        remote.run_bytes.return_value = b"abc"
        rows = audit.inventory(remote, [self._hash_row("a", b"abc"), self._hash_row("b", b"def")],
                               verify_hashes=True, batch_hashes=True)
        self.assertEqual([r["status"] for r in rows], ["hash_match", "hash_mismatch"])
        remote.run_bytes.assert_called_once_with("/bin/cat /mnt9/System/Library/a", timeout=180)

    def test_batched_truncated_reply_never_matches(self):
        remote = Mock()
        remote.run.side_effect = ["present\n" * 2, "\nXR26_MTREE_RC=0\n"]
        remote.run_bytes.return_value = b"abc"
        rows = audit.inventory(remote, [self._hash_row("a", b"abc"), self._hash_row("b", b"def")],
                               verify_hashes=True, batch_hashes=True)
        self.assertEqual([r["status"] for r in rows], ["hash_mismatch", "hash_mismatch"])

    def test_batched_rejects_unknown_or_inconsistent_metadata_results(self):
        for response in ("", "\nXR26_MTREE_RC=1\n", "\nXR26_MTREE_RC=2\n",
                         "unexpected\nXR26_MTREE_RC=0\n"):
            with self.subTest(response=response):
                remote = Mock()
                remote.run.side_effect = ["present\n", response]
                with self.assertRaises(ValueError):
                    audit.inventory(remote, [self._hash_row("a", b"abc")],
                                    verify_hashes=True, batch_hashes=True)
                remote.run_bytes.assert_not_called()

    @patch("xr26_inspector.hardware_audit.MAX_BATCH_BYTES", 4)
    def test_batched_readback_respects_memory_bound(self):
        remote = Mock()
        remote.run.side_effect = ["present\n" * 3, "\nXR26_MTREE_RC=0\n"]
        remote.run_bytes.side_effect = [b"abcd", b"xyz"]
        rows = audit.inventory(remote, [self._hash_row("a", b"ab"), self._hash_row("b", b"cd"),
                                       self._hash_row("c", b"xyz")],
                               verify_hashes=True, batch_hashes=True)
        self.assertEqual([r["status"] for r in rows], ["hash_match"] * 3)
        self.assertEqual(remote.run_bytes.call_count, 2)

    def test_batched_preserves_links_missing_and_size_limit(self):
        remote = Mock()
        remote.run.return_value = "linked\nmissing\npresent\n"
        large = ("gpu", "System/large", "f", "a" * 64, audit.MAX_HASH_BYTES + 1)
        rows = audit.inventory(remote, [self._hash_row("a", b"a"), self._hash_row("b", b"b"), large],
                               verify_hashes=True, batch_hashes=True)
        self.assertEqual([r["status"] for r in rows], ["linked", "missing", "hash_size_limit"])
        remote.run_bytes.assert_not_called()
        self.assertEqual(remote.run.call_count, 1)

    @patch("sys.stderr", new_callable=io.StringIO)
    def test_progress_reports_start_and_completed_count(self, stderr):
        remote = Mock()
        remote.run.return_value = "present\n"
        audit.inventory(remote, [self._hash_row("a", b"a")], show_progress=True)
        self.assertIn("Checking files 1-1/1", stderr.getvalue())
        self.assertIn("Audit 1/1 files (100%)", stderr.getvalue())

    def test_batch_requires_hashes(self):
        with self.assertRaises(ValueError):
            audit.inventory(Mock(), [], batch_hashes=True)

    def test_reject_incomplete_remote_reply(self):
        remote = Mock()
        remote.run.return_value = 'unexpected\n'
        with self.assertRaises(ValueError):
            audit.inventory(remote, [('gpu', 'System/file', 'f', None, 0)])

    @patch('xr26_inspector.hardware_audit.system_deploy.ensure_mounted')
    def test_unmount_on_failure(self, mount):
        remote = Mock()
        remote.run.side_effect = ['', '/dev/disk1s9 on /mnt9 (apfs, read-only)', '']
        with self.assertRaisesRegex(RuntimeError, 'test failure'):
            with audit.mounted_system(remote):
                raise RuntimeError('test failure')
        mount.assert_called_once_with(remote, '/dev/disk1s9', '/mnt9', readonly=True)
        remote.run.assert_called_with('/usr/local/bin/xr26_fastcopy --umount /mnt9', timeout=120)

    @patch('xr26_inspector.hardware_audit.system_deploy.ensure_mounted')
    def test_blocks_preexisting_mount(self, mount):
        remote = Mock()
        remote.run.return_value = '/dev/disk1s12 on /mnt10 (apfs, read-only)'
        with self.assertRaises(ValueError):
            with audit.mounted_system(remote):
                pass
        mount.assert_not_called()
