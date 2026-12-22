import unittest
from unittest.mock import patch

from xr26_inspector import device_fixes


class FakeRemote:
    def __init__(self):
        self.commands = []
        self.inputs = []
        self.files = {}
        self.native_touch = b"\x30IMG4IM4P" + b"\x00" * 349_970 + b"IM4M"

    def run(self, command, data=None, timeout=60):
        self.commands.append(command)
        self.inputs.append((command, data))
        if data is not None and command.startswith("/bin/cat > "):
            self.files[command.removeprefix("/bin/cat > ")] = data
        if command == "/sbin/mount":
            return "/dev/md0 on / (apfs)"
        if command == "/bin/cat /mnt11/active":
            return "A" * 96 + "\n"
        if command.startswith("[ -f /mnt10/Keychains/xra1n-keychain.master"):
            return "YES" if "/mnt10/Keychains/xra1n-keychain.master" in self.files else "NO"
        if command == f"[ -f {device_fixes.SYSTEM_MULTITOUCH} ] && echo YES || echo NO":
            return "YES" if device_fixes.SYSTEM_MULTITOUCH in self.files else "NO"
        if command.startswith("[ -d /mnt1/"):
            return "NO"
        if "--sync-tree" in command:
            return "FASTCOPY_DONE copied=2 errors=0"
        return ""

    def run_bytes(self, command, timeout=60):
        path = command.removeprefix("/bin/cat ")
        if path == device_fixes.NATIVE_AFPP:
            return b"afpp"
        if path.endswith("/ISP.img4") and path.startswith("/mnt11/"):
            return b"isp"
        if path.endswith("/Multitouch.img4") and path.startswith("/mnt11/"):
            return self.native_touch
        return self.files[path]


class DeviceFixesTests(unittest.TestCase):
    def test_stages_xr_camera_and_keychain_resources(self):
        remote = FakeRemote()
        volumes = {"System": "/dev/disk1s1", "Preboot": "/dev/disk1s6",
                   "XR26-System": "/dev/disk1s9", "XR26-Data": "/dev/disk1s12"}
        with patch.object(device_fixes, "verify_identity"), patch.object(
                device_fixes, "_layout", return_value=(volumes, {})), patch.object(
                device_fixes.audio_tunings, "stage", return_value={"alias_created": 4}) as audio_stage:
            result = device_fixes.stage(remote, 123, execute=True)
        audio_stage.assert_called_once_with(remote)
        self.assertTrue(result["camera_resources_ready"])
        self.assertEqual(result["audio_tunings"]["alias_created"], 4)
        self.assertTrue(result["keychain"]["master_generated"])
        data_specs = [data for command, data in remote.inputs
                      if command.startswith("/usr/sbin/mtree -U -e -p /mnt10")
                      and data and b"xra1n-keychain.master" in data]
        self.assertEqual(len(data_specs), 1)
        self.assertIn(b". type=dir uid=501 gid=20 mode=0755\n", data_specs[0])
        self.assertEqual(result["multitouch"]["sha256"], device_fixes.hashlib.sha256(remote.native_touch).hexdigest())
        self.assertEqual(remote.files[device_fixes.SYSTEM_MULTITOUCH], remote.native_touch)
        self.assertEqual(len(remote.files["/mnt10/Keychains/xra1n-keychain.master"]), 32)
        self.assertTrue(any("CMCapture.framework/D79" in command and "--sync-tree" in command
                            for command in remote.commands))
        self.assertTrue(any("--umount /mnt11" in command for command in remote.commands))

    def test_execute_stage_includes_audio_routing_resources(self):
        remote = FakeRemote()
        volumes = {"System": "/dev/disk1s1", "Preboot": "/dev/disk1s6",
                   "XR26-System": "/dev/disk1s9", "XR26-Data": "/dev/disk1s12"}
        with patch.object(device_fixes, "verify_identity"), patch.object(
                device_fixes, "_layout", return_value=(volumes, {})), patch.object(
                device_fixes, "_stage_multitouch", return_value={"sha256": "test"}), patch.object(
                device_fixes, "_initialize_keychain", return_value={}), patch.object(
                device_fixes, "_enable_camera_services", return_value=[]), patch.object(
                device_fixes.audio_tunings, "stage", return_value={"aliases": 215}) as audio_stage:
            result = device_fixes.stage(remote, 123, execute=True)
        audio_stage.assert_called_once_with(remote)
        self.assertEqual(result["audio_tunings"]["aliases"], 215)

    def test_read_only_stage_does_not_mount_or_write(self):
        remote = FakeRemote()
        volumes = {"System": "/dev/disk1s1", "Preboot": "/dev/disk1s6",
                   "XR26-System": "/dev/disk1s9", "XR26-Data": "/dev/disk1s12"}
        with patch.object(device_fixes, "verify_identity"), patch.object(
                device_fixes, "_layout", return_value=(volumes, {})):
            result = device_fixes.stage(remote, 123)
        self.assertFalse(result["device_write_performed"])
        self.assertEqual(remote.commands, [])

    def test_missing_native_camera_stops_before_keychain_write(self):
        remote = FakeRemote()
        original_run = remote.run
        def fail_source(command, data=None, timeout=60):
            if command == f"[ -d {device_fixes.NATIVE_CAMERA} ] && [ -f {device_fixes.NATIVE_AFPP} ]":
                raise RuntimeError("missing native camera")
            return original_run(command, data, timeout)
        remote.run = fail_source
        volumes = {"System": "/dev/disk1s1", "Preboot": "/dev/disk1s6",
                   "XR26-System": "/dev/disk1s9", "XR26-Data": "/dev/disk1s12"}
        with patch.object(device_fixes, "verify_identity"), patch.object(
                device_fixes, "_layout", return_value=(volumes, {})):
            with self.assertRaisesRegex(RuntimeError, "missing native camera"):
                device_fixes.stage(remote, 123, execute=True)
        self.assertNotIn("/mnt10/Keychains/xra1n-keychain.master", remote.files)

    def test_touch_firmware_is_idempotent_and_preserves_conflicting_file(self):
        remote = FakeRemote()
        first = device_fixes._stage_multitouch(remote, "A" * 96)
        second = device_fixes._stage_multitouch(remote, "A" * 96)
        self.assertFalse(first["reused"])
        self.assertTrue(second["reused"])
        self.assertEqual(sum(command.startswith("/bin/cat > ") for command in remote.commands), 1)
        remote.files[device_fixes.SYSTEM_MULTITOUCH] = b"foreign firmware"
        with self.assertRaisesRegex(ValueError, "differs from native Preboot"):
            device_fixes._stage_multitouch(remote, "A" * 96)


if __name__ == "__main__":
    unittest.main()
