import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from xr26_inspector.system_deploy import USBRemote

MODULE = "xr26_inspector.system_deploy"
READY = subprocess.CompletedProcess([], 0, "XR26_SSH_READY\n", "")
OK = subprocess.CompletedProcess([], 0, b"", b"")
FAILED = subprocess.CompletedProcess([], 1, b"", b"no master")


class USBSSHMultiplexTests(unittest.TestCase):
    def setUp(self):
        keydir = tempfile.TemporaryDirectory()
        self.addCleanup(keydir.cleanup)
        self.key = Path(keydir.name) / "key"
        self.key.touch()
        self.proxy = Mock()
        self.proxy.poll.return_value = None
        self.popen = self.enterContext(patch(MODULE + ".subprocess.Popen", return_value=self.proxy))
        self.run = self.enterContext(patch(MODULE + ".subprocess.run"))
        self.enterContext(patch(MODULE + ".time.sleep"))

    def remote(self, *, multiplex=False):
        return USBRemote(self.key, udid="XR26-RAM-DIAG", multiplex=multiplex)

    def test_default_ignores_shared_socket(self):
        self.run.return_value = READY
        with self.remote() as remote:
            self.assertIn("ControlPath=none", remote.options)
            self.assertFalse(remote.multiplex_active)
        self.assertEqual(self.run.call_count, 1)
        self.proxy.terminate.assert_called_once()

    def test_mux_private_socket_and_cleanup_order(self):
        events = []
        self.proxy.terminate.side_effect = lambda: events.append("proxy")
        def command(args, **kwargs):
            if "-O" in args:
                events.append(args[2])
                return OK
            return READY
        self.run.side_effect = command
        paths = []
        for _ in range(2):
            with self.remote(multiplex=True) as remote:
                self.assertTrue(remote.multiplex_active)
                option = next(x for x in remote.options if x.startswith("ControlPath="))
                path = Path(option.split("=", 1)[1])
                paths.append(path)
                self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
                self.assertIn("ControlPersist=60", remote.options)
            self.assertFalse(path.parent.exists())
            self.assertFalse(remote.multiplex_active)
        self.assertNotEqual(*paths)
        self.assertEqual(events, ["check", "exit", "proxy"] * 2)

    def test_failed_master_check_falls_back_to_plain_probe(self):
        self.run.side_effect = [READY, FAILED, OK, READY]
        with self.remote(multiplex=True) as remote:
            self.assertIn("ControlPath=none", remote.options)
            self.assertFalse(remote.multiplex_active)
            self.assertEqual(self.run.call_count, 4)
        self.assertEqual(self.run.call_count, 4)

    def test_timeout_probe_falls_back(self):
        self.run.side_effect = [subprocess.TimeoutExpired("ssh", 12), OK, READY]
        with self.remote(multiplex=True) as remote:
            self.assertIn("ControlPath=none", remote.options)
        self.assertEqual(self.run.call_count, 3)

    def test_exited_proxy_does_not_accept_probe(self):
        self.proxy.poll.side_effect = [None, 1, 1]
        self.run.return_value = READY
        with self.assertRaisesRegex(TimeoutError, "iproxy exited"):
            with self.remote():
                self.fail("Unexpected connection")
        self.proxy.terminate.assert_not_called()

    def test_failed_command_is_never_replayed(self):
        self.run.side_effect = [READY, OK, FAILED, OK]
        with self.remote(multiplex=True) as remote:
            with self.assertRaises(RuntimeError):
                remote.run("test -d /")
            self.assertEqual(self.run.call_count, 3)
        self.assertEqual(self.run.call_count, 4)

    def test_exception_closes_proxy_and_private_directory(self):
        self.run.side_effect = [READY, OK, OK]
        with self.assertRaisesRegex(ValueError, "fixture"):
            with self.remote(multiplex=True) as remote:
                path = Path(remote._control_dir.name)
                raise ValueError("fixture")
        self.assertFalse(path.exists())
        self.proxy.terminate.assert_called_once()


if __name__ == "__main__":
    unittest.main()
