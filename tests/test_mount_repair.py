import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import mount_repair as m
from xr26_inspector.config import save


class Remote:
    def __init__(self):
        self.files = {m.TARGET: b"old", m.TARGET + ".orig": b"stock"}
        self.writes = []
        self.commands = []
        self.mode = None

    def run_bytes(self, command, **_):
        return self.files[command.removeprefix("/bin/cat ")]

    def run(self, command, data=None, **_):
        self.commands.append(command)
        if command == "/sbin/mount":
            return (f"{m.DEVICE} on {m.MOUNT} (apfs, local, "
                    + ("read-only" if self.mode == "ro" else "read-write") + ")\n") if self.mode else ""
        if command == f"/usr/local/bin/xr26_fastcopy --umount {m.MOUNT}":
            self.mode = None
        if command == f"/bin/cat {m.MOUNT}/.xr26-install-state.json":
            return json.dumps({"volume": "XR26-System", "state": "complete", "sha384": "image"})
        if command.startswith("[ -f "):
            name = command.split()[2]
            return "YES" if name in self.files else "NO"
        if command.startswith("/bin/cat > "):
            name = command.split()[2]
            self.files[name] = data
            self.writes.append(name)
        if command.startswith("/bin/mv -f "):
            old, new = command.split()[2:]
            self.files[new] = self.files.pop(old)
            self.writes.append(new)
        return ""

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass


class MountRepairTests(unittest.TestCase):
    def stage(self, remote):
        return m._stage(remote, m._digest(b"old"), b"new", m._digest(b"stock"), "image")

    def test_verified_replacement_preserves_both_backups(self):
        remote = Remote()
        self.assertTrue(self.stage(remote))
        self.assertEqual(remote.files[m.TARGET], b"new")
        self.assertEqual(remote.files[m.BACKUP], b"old")
        self.assertEqual(remote.files[m.TARGET + ".orig"], b"stock")
        self.assertEqual(remote.writes, [m.BACKUP, m.TEMP, m.TARGET])
        before = list(remote.writes)
        self.assertFalse(self.stage(remote))
        self.assertEqual(remote.writes, before)

    def test_unknown_installed_mount_rejected(self):
        remote = Remote()
        remote.files[m.TARGET] = b"unknown"
        with self.assertRaisesRegex(ValueError, "unexpected bytes"):
            self.stage(remote)
        self.assertFalse(remote.writes)

    def test_existing_backup_mismatch_rejected(self):
        remote = Remote()
        remote.files[m.BACKUP] = b"unknown"
        with self.assertRaisesRegex(ValueError, "backup has unexpected"):
            self.stage(remote)
        self.assertFalse(remote.writes)

    def test_wrong_stock_backup_rejected(self):
        remote = Remote()
        remote.files[m.TARGET + ".orig"] = b"unknown"
        with self.assertRaisesRegex(ValueError, "Original Apple mount"):
            self.stage(remote)
        self.assertFalse(remote.writes)

    def test_bad_temporary_readback_never_replaces_target(self):
        remote = Remote()
        remote.files[m.TEMP] = b"partial"
        with self.assertRaisesRegex(ValueError, "incomplete temporary"):
            self.stage(remote)
        self.assertEqual(remote.files[m.TARGET], b"old")
        self.assertFalse(remote.writes)

    def test_mount_context_unmounts_on_error(self):
        remote = Remote()
        def mount(*args, **kwargs):
            remote.mode = "ro"
        with patch.object(m.system_deploy, "ensure_mounted", side_effect=mount):
            with self.assertRaisesRegex(RuntimeError, "test error"):
                with m._mounted(remote, readonly=True):
                    raise RuntimeError("test error")
        self.assertIsNone(remote.mode)

    def test_dry_run_never_refreshes_or_contacts_phone(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "xr26-inspector"
            root.mkdir()
            config = {"workspace": str(base), "phone": str(base / "ipsw")}
            for name in ("key", "ipsw", "img4", "legacy"):
                (base / name).write_bytes(b"old")
            fixed = root / "mount-repair/mount"
            fixed.parent.mkdir()
            fixed.write_bytes(b"new")
            save(root / "make-custom.json", {"offline_prepared": True, "boot_candidates_ready": True,
                                             "ipsw_sha256": {"phone": "abc"}})
            save(root / "flash-state.json", {"device_write_performed": True, "completed": ["reboot"],
                                             "maintenance_target_ecid": "000000000000007B"})
            save(root / "source-disk-bundle/readback.json", {"boot_mode": "disk",
                                                              "input_ipsw_sha256": {"phone": "abc"}})
            with patch.object(m.boot_transport, "validate_maintenance",
                       return_value={"target": {"ECID": 123}}), \
                    patch.object(m.workflow, "overlay_inputs", return_value={"mount": base / "legacy"}), \
                    patch.object(m.overlays_build, "uuid_count", return_value=0), \
                    patch.object(m.overlays_build, "require_uuid"), \
                    patch.object(m, "_build", return_value={"sha256": m._digest(b"new")}), \
                    patch.object(m.system_deploy, "USBRemote") as connect, \
                    patch.object(m.disk_ssh, "refresh_existing_disk_candidate") as refresh:
                result = m.repair(config, base / "key", base / "ipsw", base / "img4")
            self.assertTrue(result["dry_run"])
            self.assertFalse(result["device_write_performed"])
            connect.assert_not_called()
            refresh.assert_not_called()

    def test_execute_guards_and_refreshes_before_writable_mount(self):
        from contextlib import contextmanager
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "xr26-inspector"
            root.mkdir()
            config = {"workspace": str(base), "phone": str(base / "ipsw")}
            for name in ("key", "ipsw", "img4", "legacy"):
                (base / name).write_bytes(b"old")
            fixed = root / "mount-repair/mount"
            fixed.parent.mkdir()
            fixed.write_bytes(b"new")
            save(root / "make-custom.json", {"offline_prepared": True, "boot_candidates_ready": True,
                "ipsw_sha256": {"phone": "abc"}, "system_plan": {"target_volumes": {
                    "XR26-System": {"sha384": "image"}}}})
            save(root / "flash-state.json", {"device_write_performed": True, "completed": ["reboot"],
                                             "maintenance_target_ecid": "000000000000007B"})
            save(root / "source-disk-bundle/readback.json", {"boot_mode": "disk",
                                                             "input_ipsw_sha256": {"phone": "abc"}})
            remote = Remote()
            order = []
            @contextmanager
            def mounted(remote, *, readonly):
                order.append("readonly" if readonly else "writable")
                yield
            def refresh(*args, **kwargs):
                order.append("refresh")
                self.assertEqual(kwargs["additional_binaries"], {"mount": fixed})
            with patch.object(m.boot_transport, "validate_maintenance",
                       return_value={"target": {"ECID": 123}}), \
                    patch.object(m.workflow, "overlay_inputs", return_value={"mount": base / "legacy"}), \
                    patch.object(m.overlays_build, "uuid_count", return_value=0), \
                    patch.object(m.overlays_build, "require_uuid"), \
                    patch.object(m, "_build", return_value={"sha256": m._digest(b"new"),
                                                            "stock_sha256": m._digest(b"stock")}), \
                    patch.object(m.system_deploy, "USBRemote", return_value=remote), \
                    patch.object(m, "verify_identity"), \
                    patch.object(m.system_deploy, "_layout", return_value=({"XR26-System": m.DEVICE}, {})), \
                    patch.object(m, "_mounted", side_effect=mounted), \
                    patch.object(m.trustcache, "missing_cdhashes", return_value=[]), \
                    patch.object(m.disk_ssh, "refresh_existing_disk_candidate", side_effect=refresh):
                result = m.repair(config, base / "key", base / "ipsw", base / "img4", execute=True)
            self.assertEqual(order, ["readonly", "refresh", "writable"])
            self.assertTrue(result["completed"])
            self.assertTrue(result["device_write_performed"])
            self.assertEqual(remote.files[m.TARGET], b"new")
            self.assertFalse(result["data_role_modified"])
