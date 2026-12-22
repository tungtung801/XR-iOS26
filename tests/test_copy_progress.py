"""Exercise live SSH output and native tree-copy metadata/resume behavior."""
import os
import platform
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector.system_deploy import USBRemote


class CopyStreamTests(unittest.TestCase):
    def setUp(self):
        self.remote = object.__new__(USBRemote)
        self.remote.options = []
        self.children = []
        original_popen = subprocess.Popen

        def local_ssh(command, **kwargs):
            self.assertEqual(command[0], "ssh")
            child = original_popen(shlex.split(command[-1]), **kwargs)
            self.children.append(child)
            return child

        patcher = patch("xr26_inspector.system_deploy.subprocess.Popen", side_effect=local_ssh)
        patcher.start()
        self.addCleanup(patcher.stop)

    def command(self, script):
        return shlex.join([sys.executable, "-u", "-c", script])

    def test_displays_stderr_before_command_finishes_and_preserves_result(self):
        seen_while_running = []

        def display(line, **_):
            if line == "FASTCOPY_PROG copied=1":
                seen_while_running.append(self.children[-1].poll() is None)

        command = self.command("import sys,time; print('FASTCOPY_PROG copied=1', file=sys.stderr); "
                               "time.sleep(0.2); print('FASTCOPY_DONE errors=0', end='')")
        with patch("builtins.print", side_effect=display):
            result = self.remote.run_streamed(command, timeout=5)
        self.assertEqual(seen_while_running, [True])
        self.assertEqual(result, "FASTCOPY_PROG copied=1\nFASTCOPY_DONE errors=0")

    def test_silent_command_shows_heartbeat(self):
        with patch("builtins.print") as display:
            result = self.remote.run_streamed(
                self.command("import time; time.sleep(0.15)"), timeout=5, heartbeat_interval=0.03)
        self.assertEqual(result, "")
        self.assertTrue(any("Copy still running:" in str(call.args[0]) for call in display.call_args_list))

    def test_failure_preserves_device_error_and_exit_status(self):
        with patch("builtins.print"), self.assertRaisesRegex(RuntimeError, r"failed \(7\).*[\s\S]*disk full"):
            self.remote.run_streamed(self.command("import sys; print('disk full', file=sys.stderr); sys.exit(7)"))

    def test_timeout_stops_host_process(self):
        with patch("builtins.print"), self.assertRaisesRegex(TimeoutError, "tree copy exceeded"):
            self.remote.run_streamed(self.command("import time; time.sleep(5)"), timeout=0.1)
        self.assertIsNotNone(self.children[-1].poll())

    def test_sync_commands_use_streaming_and_binary_commands_do_not(self):
        with patch.object(self.remote, "run_streamed", return_value="errors=0") as streamed:
            self.assertEqual(self.remote.run("/usr/local/bin/xr26_fastcopy --sync-tree /mnt1 /mnt9", timeout=7200), "errors=0")
        streamed.assert_called_once_with("/usr/local/bin/xr26_fastcopy --sync-tree /mnt1 /mnt9", timeout=7200)
        with patch.object(self.remote, "run_streamed", side_effect=AssertionError("binary output must not stream")):
            with patch("xr26_inspector.system_deploy.subprocess.run") as run:
                run.return_value = subprocess.CompletedProcess([], 0, b"\x00", b"")
                self.assertEqual(self.remote.run("cat", data=b"\x00"), "\x00")


@unittest.skipUnless(platform.system() == "Darwin", "copyfile metadata tests require macOS")
class NativeFastCopyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.executable = Path(cls.temp.name) / "fastcopy"
        source = Path(__file__).resolve().parents[1] / "src/xr26_inspector/device/xr26_fastcopy.c"
        subprocess.run(["clang", "-O2", "-Wall", "-Wextra", "-Werror", str(source),
                        "-o", str(cls.executable)], check=True, capture_output=True)

    def test_copy_preserves_content_permissions_times_xattrs_and_links_then_skips(self):
        with tempfile.TemporaryDirectory() as directory:
            source, target = Path(directory) / "source", Path(directory) / "target"
            (source / "dir").mkdir(parents=True)
            data = source / "dir/tool"
            content = b"XR26" * 4096
            data.write_bytes(content)
            subprocess.run(["/usr/bin/xattr", "-w", "com.xr26.test", "metadata", str(data)], check=True)
            data.chmod(0o4755)
            timestamps = (1700000000123456789, 1700000000987654321)
            os.utime(data, ns=timestamps)
            (source / "link").symlink_to("dir/tool")
            result = subprocess.run([str(self.executable), "--sync-tree", str(source), str(target)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("FASTCOPY_START", result.stderr)
            self.assertIn("FASTCOPY_PROG", result.stderr)
            self.assertIn("copied_bytes=16384", result.stdout)
            self.assertIn("errors=0", result.stdout)
            copied = target / "dir/tool"
            stat = copied.stat()
            self.assertEqual(stat.st_mode & 0o7777, 0o4755)
            self.assertEqual((stat.st_uid, stat.st_gid), (data.stat().st_uid, data.stat().st_gid))
            self.assertEqual((stat.st_atime_ns, stat.st_mtime_ns), timestamps)
            self.assertEqual(subprocess.check_output(["/usr/bin/xattr", "-p", "com.xr26.test", str(copied)]), b"metadata\n")
            self.assertEqual(copied.read_bytes(), content)
            self.assertEqual(os.readlink(target / "link"), "dir/tool")
            resumed = subprocess.run([str(self.executable), "--sync-tree", str(source), str(target)],
                                     capture_output=True, text=True)
            self.assertEqual(resumed.returncode, 0, resumed.stderr)
            self.assertIn("copied=0 skipped=1", resumed.stdout)
            self.assertIn("skipped_bytes=16384", resumed.stdout)

    def test_copy_failure_returns_nonzero_with_details(self):
        result = subprocess.run([str(self.executable), "--sync-tree", "/no-such-xr26-source", "/unused"],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ERR lstat dir", result.stderr)
        self.assertIn("errors=1", result.stdout)

    def test_directory_metadata_reuse_fresh_and_resumed(self):
        # This checks avoided source-side lookups, not wall-clock throughput.
        with tempfile.TemporaryDirectory() as directory:
            source, target = Path(directory) / "source", Path(directory) / "target"
            source.mkdir()
            group = source / "parent"
            group.mkdir()
            for index in range(128):
                leaf = group / f"leaf-{index}"
                leaf.mkdir()
                (leaf / "file").write_bytes(f"fixture {index}".encode())
            group.chmod(0o750)
            timestamp = 1700000000987654321
            os.utime(group, ns=(timestamp, timestamp))
            command = [str(self.executable), "--sync-tree", str(source), str(target)]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("dirs=130 copied=128 skipped=0", result.stdout)
            self.assertIn("source_dir_stat_reused=129", result.stdout)
            self.assertEqual((target / "parent").stat().st_mode & 0o777, 0o750)
            self.assertEqual((target / "parent").stat().st_mtime_ns, timestamp)
            self.assertEqual((target / "parent/leaf-127/file").read_bytes(), b"fixture 127")
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("dirs=130 copied=0 skipped=128", result.stdout)
            self.assertIn("source_dir_stat_reused=129", result.stdout)

    def test_destination_root_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, target, outside = root / "source", root / "target", root / "outside"
            source.mkdir()
            outside.mkdir()
            (source / "file").write_bytes(b"must not copy")
            target.symlink_to(outside, target_is_directory=True)
            result = subprocess.run([str(self.executable), "--sync-tree", str(source), str(target)],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("destination is not a physical directory", result.stderr)
            self.assertTrue(target.is_symlink())
            self.assertEqual(list(outside.iterdir()), [])

    def test_nested_destination_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, target, outside = root / "source", root / "target", root / "outside"
            (source / "dir").mkdir(parents=True)
            target.mkdir()
            outside.mkdir()
            (source / "dir/file").write_bytes(b"must not copy")
            (target / "dir").symlink_to(outside, target_is_directory=True)
            result = subprocess.run([str(self.executable), "--sync-tree", str(source), str(target)],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("destination is not a physical directory", result.stderr)
            self.assertTrue((target / "dir").is_symlink())
            self.assertEqual(list(outside.iterdir()), [])

    def test_source_root_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, target, link = root / "source", root / "target", root / "link"
            source.mkdir()
            (source / "file").write_bytes(b"must not copy")
            link.symlink_to(source, target_is_directory=True)
            result = subprocess.run([str(self.executable), "--sync-tree", str(link), str(target)],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("source is not a directory", result.stderr)
            self.assertFalse(target.exists())
