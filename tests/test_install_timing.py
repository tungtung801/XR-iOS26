"""Exercise timing instrumentation without any physical device or firmware."""
import hashlib
import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from xr26_inspector.install_timing import phase
from xr26_inspector.system_deploy import USBRemote


def records(stderr):
    return [json.loads(line.removeprefix("XR26_TIMING "))
            for line in stderr.getvalue().splitlines()
            if line.startswith("XR26_TIMING ")]


class InstallTimingTests(unittest.TestCase):
    def test_success(self):
        out = io.StringIO()
        with redirect_stderr(out), patch("xr26_inspector.install_timing.time.monotonic", side_effect=[10, 12.25]):
            with phase("stage_image", volume="XR26-System", planned_bytes=128):
                pass
        self.assertEqual(records(out), [{"phase": "stage_image", "volume": "XR26-System",
                                        "planned_bytes": 128, "elapsed_seconds": 2.25, "status": "ok"}])

    def test_failure_is_not_replaced_and_runs_once(self):
        out = io.StringIO()
        failure = RuntimeError("original failure")
        calls = []
        with redirect_stderr(out), self.assertRaises(RuntimeError) as caught:
            with phase("fastcopy"):
                calls.append(1)
                raise failure
        self.assertIs(caught.exception, failure)
        self.assertEqual(calls, [1])
        self.assertEqual(records(out)[0]["status"], "failed")
        self.assertNotIn("original failure", out.getvalue())

    def test_interrupt(self):
        out = io.StringIO()
        with redirect_stderr(out), self.assertRaises(KeyboardInterrupt):
            with phase("populate_total"):
                raise KeyboardInterrupt
        self.assertEqual(records(out)[0]["status"], "interrupted")

    def test_repeated_decorated_calls(self):
        @phase("populate_total")
        def work():
            return "same result"
        out = io.StringIO()
        with redirect_stderr(out):
            self.assertEqual(work(), "same result")
            self.assertEqual(work(), "same result")
        self.assertEqual(len(records(out)), 2)

    def test_closed_log_does_not_mask_failure(self):
        out = io.StringIO()
        out.close()
        failure = RuntimeError("original failure")
        with redirect_stderr(out), self.assertRaises(RuntimeError) as caught:
            with phase("fastcopy"):
                raise failure
        self.assertIs(caught.exception, failure)

    def test_verified_transfer_and_resume_timings(self):
        # Run the actual transfer protocol against local shell subprocesses only.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = bytes(range(256)) * 1024
            source = root / "source.dmg"
            source.write_bytes(data)
            destination = root / "staged.dmg"
            partial = Path(str(destination) + ".partial")
            partial.write_bytes(data[:4097])
            digest = hashlib.sha384(data).hexdigest()
            remote = object.__new__(USBRemote)
            remote.options = []
            original_popen = subprocess.Popen
            commands = []

            def local_ssh(command, **kwargs):
                self.assertEqual(command[0], "ssh")
                commands.append(command[-1])
                return original_popen(["/bin/sh", "-c", command[-1]], **kwargs)

            out = io.StringIO()
            with redirect_stderr(out), redirect_stdout(io.StringIO()), \
                    patch("xr26_inspector.system_deploy.subprocess.Popen", side_effect=local_ssh):
                remote.upload_verified(source, str(destination), digest)
                self.assertEqual(destination.read_bytes(), data)
                self.assertFalse(partial.exists())
                remote.upload_verified(source, str(destination), digest)
            entries = records(out)
            self.assertEqual([x["phase"] for x in entries],
                             ["verify_existing_partial", "upload_stream", "verify_uploaded_image", "verify_existing_image"])
            self.assertEqual(entries[1]["planned_bytes"], len(data) - 4097)
            self.assertEqual(entries[2]["verification"], "sha384")
            self.assertTrue(all(x["status"] == "ok" for x in entries))
            self.assertEqual(sum(cmd.startswith("/bin/cat >") for cmd in commands), 1)

    def test_corrupt_staged_file_is_not_reused(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source.dmg"
            source.write_bytes(b"expected")
            remote = object.__new__(USBRemote)
            out = io.StringIO()
            with redirect_stderr(out), redirect_stdout(io.StringIO()), \
                    patch.object(remote, "run", return_value=""), \
                    patch.object(remote, "_image_exists", return_value=True), \
                    patch.object(remote, "_read_image_hash", return_value=(8, "wrong")), \
                    self.assertRaises(ValueError):
                remote.upload_verified(source, "/staged/image.dmg", "expected-digest")
            self.assertEqual(records(out)[0]["status"], "failed")
