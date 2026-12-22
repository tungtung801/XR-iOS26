import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import data_root_repair as d
from xr26_inspector.config import save


class Remote:
    def __init__(self, metadata="legacy"):
        self.metadata = metadata
        self.mode = None
        self.writes = []
        self.commands = []

    def run(self, cmd, data=None, **_):
        self.commands.append(cmd)
        if cmd == "/sbin/mount":
            flags = "read-only" if self.mode == "ro" else "local"
            return f"{d.DEVICE} on {d.MOUNT} (apfs, {flags})\n" if self.mode else ""
        if cmd == f"/usr/local/bin/xr26_fastcopy --umount {d.MOUNT}":
            self.mode = None
        if cmd == f"/bin/cat {d.MOUNT}/.xr26-data-state.json":
            return json.dumps({"source_sha384": "a"*96, "state": "complete"})
        if cmd == d.CHECK:
            if ((data == d.EXPECTED and self.metadata == "expected") or
                    (data == d.LEGACY and self.metadata == "legacy")):
                return ""
            return "root differs"
        if cmd.startswith("/usr/sbin/mtree -U"):
            if self.mode != "rw":
                raise RuntimeError("attempted write on read-only mount")
            self.writes.append(data)
            self.metadata = "expected"
        return ""

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass


class DataRootRepairTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.base = Path(td.name)
        self.root = self.base / "xr26-inspector"
        self.config = {"workspace": str(self.base)}
        self.key = self.base / "key"
        self.key.write_text("test")
        save(self.root / "make-custom.json", {"offline_prepared": True, "boot_candidates_ready": True,
            "system_plan": {"target_volumes": {"XR26-System": {"sha384": "a"*96}}}})
        save(self.root / "flash-state.json", {"device_write_performed": True, "completed": ["reboot"],
                                             "maintenance_target_ecid": "000000000000007B"})

    def repair(self, remote, execute=False):
        def mount(*_, readonly=False):
            remote.mode = "ro" if readonly else "rw"
        with patch.object(d.boot_transport, "validate_maintenance", return_value={"target": {"ECID": 123}}), \
                patch.object(d, "verify_identity"), \
                patch.object(d.system_deploy, "_layout",
                             return_value=({"Data": "/dev/disk1s2", "XR26-Data": d.DEVICE}, {})), \
                patch.object(d.system_deploy, "USBRemote", return_value=remote), \
                patch.object(d.system_deploy, "ensure_mounted", side_effect=mount):
            return d.repair(self.config, self.key, execute=execute)

    def test_default_inspects_read_only(self):
        remote = Remote()
        result = self.repair(remote)
        self.assertTrue(result["before"]["matches_known_bad"])
        self.assertFalse(result["before"]["matches_expected"])
        self.assertFalse(result["device_write_performed"])
        self.assertEqual(remote.writes, [])
        self.assertIsNone(remote.mode)

    def test_exact_known_bad_repaired_and_verified(self):
        remote = Remote()
        result = self.repair(remote, execute=True)
        self.assertTrue(result["completed"])
        self.assertTrue(result["after"]["matches_expected"])
        self.assertTrue(result["device_write_performed"])
        self.assertEqual(remote.writes, [d.EXPECTED])
        self.assertIsNone(remote.mode)
        self.assertFalse(self.repair(remote, execute=True)["device_write_performed"])
        self.assertEqual(remote.writes, [d.EXPECTED])

    def test_unknown_metadata_never_changed(self):
        remote = Remote("unexpected")
        with self.assertRaisesRegex(ValueError, "preserved"):
            self.repair(remote, execute=True)
        self.assertEqual(remote.writes, [])
        self.assertIsNone(remote.mode)
