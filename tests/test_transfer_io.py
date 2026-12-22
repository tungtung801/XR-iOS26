"""Local subprocess fixtures; never connect to a phone or invoke real SSH."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from xr26_inspector import system_deploy
from xr26_inspector.transfer_io import drain_transfer, STDERR_LIMIT


class TransferIOTests(unittest.TestCase):
    def child(self, code):
        process = subprocess.Popen([sys.executable, "-c", code],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(process.wait)
        self.addCleanup(lambda: process.kill() if process.poll() is None else None)
        return process

    def assert_reaped(self, process):
        self.assertIsNotNone(process.poll())
        self.assertTrue(process.stdout.closed)
        self.assertTrue(process.stderr.closed)

    def test_stderr_flood_does_not_block_readback_and_tail_is_bounded(self):
        process = self.child("import sys; sys.stderr.buffer.write(b'e'*2097152+b'END'); "
                             "sys.stderr.flush(); sys.stdout.buffer.write(b'x'*1048576)")
        data = bytearray()
        status, stderr = drain_transfer(process, timeout=5, on_stdout=data.extend)
        self.assertEqual(status, 0)
        self.assertEqual(data, b"x" * 1048576)
        self.assertEqual(len(stderr), STDERR_LIMIT)
        self.assertTrue(stderr.endswith(b"END"))
        self.assert_reaped(process)

    def test_unused_stdout_is_drained(self):
        process = self.child("import sys; sys.stdout.buffer.write(b'x'*2097152); "
                             "sys.stdout.flush(); sys.stderr.write('done')")
        status, stderr = drain_transfer(process, timeout=5)
        self.assertEqual((status, stderr), (0, b"done"))
        self.assert_reaped(process)

    def test_deadline_interrupts_open_but_silent_pipes(self):
        process = self.child("import time; time.sleep(30)")
        with self.assertRaisesRegex(TimeoutError, "exceeded"):
            drain_transfer(process, timeout=0.2)
        self.assert_reaped(process)

    def test_deadline_also_applies_after_eof(self):
        process = self.child("import os,time; os.close(1); os.close(2); time.sleep(30)")
        with self.assertRaises(TimeoutError):
            drain_transfer(process, timeout=0.2)
        self.assert_reaped(process)

    def test_nonzero_status_and_stderr_are_preserved(self):
        process = self.child("import sys; sys.stderr.write('synthetic failure'); sys.exit(7)")
        status, stderr = drain_transfer(process, timeout=5)
        self.assertEqual((status, stderr), (7, b"synthetic failure"))
        self.assert_reaped(process)

    def test_consumer_failure_reaps_child(self):
        process = self.child("import sys,time; sys.stdout.write('data'); sys.stdout.flush(); time.sleep(30)")
        def fail(_):
            raise ValueError("bad image")
        with self.assertRaisesRegex(ValueError, "bad image"):
            drain_transfer(process, timeout=5, on_stdout=fail)
        self.assert_reaped(process)


class ImageTransferFaultTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "source.dmg"
        self.data = bytes(range(256)) * 8192
        self.source.write_bytes(self.data)
        self.destination = self.root / "staged" / "target.dmg"
        self.partial = Path(str(self.destination) + ".partial")
        self.remote = object.__new__(system_deploy.USBRemote)
        self.remote.options = []
        self.commands = []
        self.original_popen = subprocess.Popen

    def local_ssh(self, command, **kwargs):
        self.assertEqual(command[0], "ssh")
        self.commands.append(command[-1])
        if command[-1].startswith(("/bin/cat > ", "/bin/cat >> ")):
            command = self.upload_command(command[-1])
        else:
            command = ["/bin/sh", "-c", command[-1]]
        return self.original_popen(command, **kwargs)

    def upload_command(self, command):
        return ["/bin/sh", "-c", command]

    def transfer(self, timeout=5):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), \
                patch("xr26_inspector.system_deploy.subprocess.Popen", side_effect=self.local_ssh), \
                patch.object(system_deploy, "IMAGE_TRANSFER_TIMEOUT", timeout):
            self.remote.upload_verified(self.source, str(self.destination),
                                        hashlib.sha384(self.data).hexdigest())

    def assert_partial_preserved(self):
        self.assertTrue(self.partial.is_file())
        self.assertFalse(self.destination.exists())
        self.assertFalse(any(c.startswith("/bin/mv ") for c in self.commands))

    def test_successful_early_exit_cannot_promote_partial(self):
        self.upload_command = lambda _: [sys.executable, "-c",
            "import os,sys; open(sys.argv[1], 'wb').write(os.read(0, 16))", str(self.partial)]
        with self.assertRaisesRegex(ValueError, "expected source length"):
            self.transfer()
        self.assert_partial_preserved()
        self.assertEqual(self.partial.read_bytes(), self.data[:16])

    def test_stalled_upload_retains_partial_and_does_not_retry(self):
        self.upload_command = lambda _: [sys.executable, "-c",
            "import os,sys,time; open(sys.argv[1], 'wb').write(os.read(0, 16)); time.sleep(30)",
            str(self.partial)]
        with self.assertRaises(TimeoutError):
            # Enough startup time even on a loaded system.
            self.transfer(timeout=1.0)
        self.assert_partial_preserved()
        self.assertEqual(self.partial.read_bytes(), self.data[:16])
        self.assertEqual(sum(c.startswith("/bin/cat >") for c in self.commands), 1)

    def test_equal_size_wrong_data_is_still_rejected(self):
        self.upload_command = lambda _: [sys.executable, "-c",
            "import sys; d=sys.stdin.buffer.read(); open(sys.argv[1], 'wb').write(b'!'*len(d))",
            str(self.partial)]
        with self.assertRaisesRegex(ValueError, "readback mismatch"):
            self.transfer()
        self.assert_partial_preserved()
        self.assertEqual(self.partial.stat().st_size, len(self.data))

    def test_large_stderr_during_upload_does_not_hang(self):
        self.upload_command = lambda _: [sys.executable, "-c",
            "import sys; sys.stderr.buffer.write(b'e'*2097152); sys.stderr.flush(); "
            "open(sys.argv[1], 'wb').write(sys.stdin.buffer.read())", str(self.partial)]
        self.transfer()
        self.assertEqual(self.destination.read_bytes(), self.data)
        self.assertFalse(self.partial.exists())
