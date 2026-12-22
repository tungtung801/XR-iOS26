"""Host-only regression checks; no physical iPhone, IPSWs or Xcode required."""
import hashlib
import os
import plistlib
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import device_check, env_check, image_extract, system_deploy

ROOT = Path(__file__).resolve().parents[1]


class HostRegressions(unittest.TestCase):
    def test_missing_device_tools_are_reported_without_invocation(self):
        with patch.object(device_check, "_which", side_effect=["not found", "/path/to/ideviceinfo"]), \
             patch.object(device_check, "_run") as run:
            report = device_check.inspect()
        self.assertFalse(report["ready"])
        self.assertEqual(report["missing_tools"], ["idevice_id"])
        run.assert_not_called()

    def test_16_6_xr_is_identified_as_unsupported_native_baseline(self):
        responses = [subprocess.CompletedProcess([], 0, text + "\n", "")
                     for text in ("private-udid", "iPhone11,8", "16.6", "20G75")]
        with patch.object(device_check, "_which", return_value="tool"), \
             patch.object(device_check, "_run", side_effect=responses):
            report = device_check.inspect()
        self.assertFalse(report["ready"])
        self.assertEqual(report["mismatches"]["ProductVersion"],
                         {"actual": "16.6", "expected": "18.7.12"})
        self.assertEqual(report["mismatches"]["BuildVersion"],
                         {"actual": "20G75", "expected": "22H390"})
        self.assertNotIn("private-udid", str(report))
        self.assertIn("Do not flash", report["reason"])

    def test_executable_detection_rejects_file_without_execute_bits(self):
        with tempfile.TemporaryDirectory() as tmp:
            tool = Path(tmp) / "tool"
            tool.write_text("#!/bin/sh\n")
            tool.chmod(0o644)
            self.assertFalse(env_check._executable(tool))
            tool.chmod(0o755)
            self.assertTrue(env_check._executable(tool))

    def test_bundled_executable_bits(self):
        for name in ("xr26.sh", "bin/img4", "bin/ipsw", "bin/tsschecker",
                     "bin/host/macos/arm64/img4", "bin/host/macos/x86_64/img4",
                     "bin/host/macos/tsschecker"):
            self.assertTrue(os.access(ROOT / name, os.X_OK), name)

    def test_non_mac_does_not_select_macos_wrapper(self):
        with patch.object(env_check.platform, "system", return_value="Linux"), \
             patch.object(env_check.shutil, "which", return_value="/custom/ipsw"):
            self.assertEqual(env_check._which("ipsw"), "/custom/ipsw")

    def test_plain_dmg_hashes_in_one_pass_and_keeps_manifest_check(self):
        payload = b"example cryptex payload"
        member = "app.dmg"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ipsw = root / "phone.ipsw"
            manifest = {"BuildIdentities": [{"Info": {"DeviceClass": "n104ap"},
                        "Manifest": {"Cryptex1,AppOS": {"Info": {"Path": member},
                        "Digest": hashlib.sha384(payload).digest()}}}]}
            with zipfile.ZipFile(ipsw, "w") as archive:
                archive.writestr("BuildManifest.plist", plistlib.dumps(manifest))
                archive.writestr(member, payload)
            with patch.object(image_extract, "_digests", wraps=image_extract._digests) as hashes:
                report = image_extract.extract_image("phone-app", {"phone": str(ipsw)},
                                                     root / "images", root / "unused")
                self.assertEqual(hashes.call_count, 1)
                self.assertEqual(hashes.call_args.args[1:], ("sha384", "sha256"))
            self.assertTrue(report["manifest_sha384_verified"])
            self.assertEqual(report["sha384"], hashlib.sha384(payload).hexdigest())
            self.assertEqual(report["wrapper_sha256"], hashlib.sha256(payload).hexdigest())

    def test_mtree_size_parser_supports_continuation_and_rejects_missing_size(self):
        remote = object.__new__(system_deploy.USBRemote)
        with patch.object(remote, "run", return_value="image.dmg type=file \\\n    size=262144\n") as run:
            self.assertEqual(remote._remote_image_size("/staged/image.dmg"), 262144)
            run.assert_called_once_with("/usr/sbin/mtree -c -k type,size -p /staged")
        with patch.object(remote, "run", return_value="unrelated.dmg size=100\n"):
            with self.assertRaisesRegex(ValueError, "Cannot read saved image size"):
                remote._remote_image_size("/staged/image.dmg")

    def test_build_cache_requires_exact_names_pinned_raw_and_unchanged_container(self):
        from xr26_inspector.checkpoints import verified_outputs_match
        from xr26_inspector.source_boot import digest
        from xr26_inspector import kernel_build
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = root / "KernelCache.macho"
            container = root / "KernelCache.im4p"
            raw.write_bytes(b"macho")
            container.write_bytes(b"verified container")
            pinned = digest(raw)
            names = (raw.name, container.name)
            report = {"offline_verified": True, "final_sha256": pinned,
                      "files": {name: digest(root / name) for name in names}}
            def valid(check):
                return verified_outputs_match(root, check, names,
                                              pinned={raw.name: pinned}, digest=digest)
            self.assertTrue(valid(report))
            self.assertFalse(valid({**report, "offline_verified": False}))
            self.assertFalse(valid({**report, "files": {raw.name: pinned, "other": digest(container)}}))
            self.assertFalse(valid({**report, "files": {**report["files"], raw.name: "0" * 64}}))

            # Both actual kernel-builder entrypoints must refuse reuse after a
            # same-size container change, despite the unchanged raw Mach-O.
            from xr26_inspector.config import save
            save(root / "kernel-build.json", report)
            tool = root / "tool"
            tool.touch()
            with patch.object(kernel_build, "FINAL_SHA256", pinned), \
                 patch.object(kernel_build, "MAINTENANCE_SHA256", pinned):
                self.assertTrue(kernel_build.build(root, root, root, root, tool, tool)["reused"])
                self.assertTrue(kernel_build.build_maintenance(root, root, tool, tool)["reused"])
                container.write_bytes(b"corrupted container")
                self.assertFalse(valid(report))
                # There is deliberately no donor kernel in this fixture.
                # A cache miss must enter the rebuild and fail before packing.
                with self.assertRaises(FileNotFoundError):
                    kernel_build.build(root, root, root, root, tool, tool)
                with self.assertRaises(FileNotFoundError):
                    kernel_build.build_maintenance(root, root, tool, tool)

    def test_device_tree_and_iboot_reject_cached_report_with_wrong_file_names(self):
        from xr26_inspector import device_tree_build, iboot_build
        from xr26_inspector.config import save
        from xr26_inspector.source_boot import digest
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tool = root / "tool"
            tool.touch()
            bogus = root / "unrelated"
            bogus.write_bytes(b"unrelated")
            empty = digest(bogus)
            dt = {"stock_sha256": device_tree_build.STOCK_SHA256,
                  "patched_sha256": device_tree_build.EXPECTED_SHA256,
                  "offline_verified": True, "files": {"tool": digest(tool), "unrelated": empty}}
            save(root / "devicetree-build.json", dt)
            with self.assertRaises(FileNotFoundError):
                device_tree_build.build(root, root, tool, tool)
            dt["patched_sha256"] = device_tree_build.MAINTENANCE_SHA256
            save(root / "devicetree-build.json", dt)
            with self.assertRaises(FileNotFoundError):
                device_tree_build.build_maintenance(root, root, tool, tool)
            iboot = {"stock_sha256": iboot_build.STOCK_SHA256,
                     "patched_sha256": iboot_build.EXPECTED_SHA256,
                     "boot_args": iboot_build.MAINTENANCE_BOOT_ARGS.decode(),
                     "offline_verified": True,
                     "files": {"tool": digest(tool), "unrelated": empty, "devicetree-build.json": digest(root / "devicetree-build.json")}}
            save(root / "iboot-build.json", iboot)
            with self.assertRaises(FileNotFoundError):
                iboot_build.build(root, root, tool)
            with self.assertRaises(FileNotFoundError):
                iboot_build.build_maintenance(root, root, tool)
