import tempfile
import unittest
from contextlib import ExitStack, nullcontext
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import workflow
from xr26_inspector.config import load, save


class FakeRemote:
    def __init__(self):
        self.commands = []

    def __enter__(self):
        return self
    def __exit__(self, *_):
        return False

    def run(self, command, **_):
        self.commands.append(command)
        return ""


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = {"workspace": str(self.root)}
        save(self.root / "xr26-inspector/make-custom.json", {
            "offline_prepared": True,
            "boot_candidates_ready": True,
            "ipsw_sha256": {"xr": "a", "ipad": "b", "phone": "c"},
            "images": {"phone-os": "main", "ipad-system": "sys", "phone-app": "app"},
        })

    def test_flash_dry_run_never_connects_to_device(self):
        self._check_dry_run(clean_activation=False)

    def test_clean_flash_dry_run_never_connects_to_device(self):
        self._check_dry_run(clean_activation=True)

    def _check_dry_run(self, clean_activation):
        with patch.object(workflow, "audit", return_value={
                "xr": {"sha256": "a"}, "ipad": {"sha256": "b"}, "phone": {"sha256": "c"}}), patch.object(workflow.boot_transport, "validate_maintenance", return_value={
                "target": {"ECID": 123}}), patch.object(workflow.boot_transport, "validate_disk"), patch.object(
                workflow.system_plan, "plan_images", return_value={"target_volumes": {}}), patch.object(
                workflow, "built_inputs", return_value={}), patch.object(
                workflow, "overlay_inputs", return_value={}), patch.object(
                workflow, "nano_stub_inputs", return_value={}), patch.object(
                workflow.disk_ssh, "extract_payload", return_value={}), patch.object(
                workflow.trustcache, "missing_cdhashes", return_value=[]), patch.object(
                workflow.ramdisk_deploy, "deploy_fixes", return_value={"complete": True, "total_files": 218}), patch.object(
                workflow.system_deploy, "USBRemote") as remote:
            result = workflow.flash(self.config, loader=Path("loader"), irecovery=Path("irecovery"),
                                    ssh_key=Path("key"), clean_activation=clean_activation)
        self.assertEqual(result["planned_files"], 218)
        self.assertFalse(result["device_write_performed"])
        if clean_activation:
            self.assertEqual(result["activation_mode"], "clean")
            self.assertNotIn("capture_activation_records", result["steps"])
            self.assertNotIn("restore_activation_records", result["steps"])
            self.assertIn("verify_native_system", result["steps"])
            self.assertIn("leave_activation_to_setup", result["steps"])
        remote.assert_not_called()

    def test_ticket_raw_candidates_after_build_without_device_writes(self):
        root = self.root / "xr26-inspector"
        hashes = {"xr": "a", "ipad": "b", "phone": "c"}
        sources = {}
        for role in ("disk", "maintenance"):
            folder = root / f"source-{role}"
            folder.mkdir(parents=True)
            payload = folder / "payload"
            payload.write_bytes(role.encode())
            import hashlib
            save(folder / "readback.json", {"offline_verified": True, "boot_mode": role,
                "input_ipsw_sha256": hashes,
                "files": {"payload": {"bytes": payload.stat().st_size,
                                     "sha256": hashlib.sha256(payload.read_bytes()).hexdigest()}}})
            (folder / "boot.sh").write_text("#!/bin/sh\n")
            sources[f"{role}_raw"] = str(folder)
        save(root / "make-custom.json", {"offline_prepared": True,
            "boot_candidates_ready": False, "ipsw_sha256": hashes,
            "source_bootchain": sources})
        ticket = root / "ticket.im4m"
        ticket.write_bytes(b"ticket")
        with patch.object(workflow.bootchain_build, "finalize_source_bundle") as finalize, patch.object(
                workflow.boot_transport, "validate_disk", return_value={"target": {"ECID": 123}}), patch.object(
                workflow.boot_transport, "validate_maintenance", return_value={"target": {"ECID": 123}}):
            result = workflow.finalize_raw_candidates(self.config, ticket, root / "img4")
        self.assertEqual(finalize.call_count, 2)
        self.assertTrue(result["boot_candidates_ready"])
        self.assertTrue(result["source_bootchain"]["ticketed"])
        self.assertEqual(load(root / "make-custom.json")["ticket_sha256"]["disk"],
                         result["ticket_sha256"]["disk"])

    def test_flash_execute_orders_stages_and_saves_checkpoint(self):
        self._check_flash_execute_order(clean_activation=False)

    def test_clean_flash_never_calls_activation_capture_or_restore(self):
        save(self.root / "xr26-inspector/flash-state.json", {
            "completed": ["maintenance_ram_upload"], "device_write_attempted": False,
            "device_write_performed": False, "failure": {"stage": "capture_activation_records"}})
        self._check_flash_execute_order(clean_activation=True)

    def _check_flash_execute_order(self, clean_activation):
        order = []
        optional = self.root / "xr26-inspector/h11_stage_v59"
        optional.mkdir(parents=True)
        def step(name, result=None):
            def call(*_, **__):
                order.append(name)
                return result or {}
            return call
        fake = FakeRemote()
        patches = (
            patch.object(workflow, "audit", return_value={
                "xr": {"sha256": "a"}, "ipad": {"sha256": "b"}, "phone": {"sha256": "c"}}),
            patch.object(workflow.boot_transport, "validate_maintenance",
                         return_value={"target": {"ECID": 123}}),
            patch.object(workflow.boot_transport, "validate_disk"),
            patch.object(workflow.system_plan, "plan_images", return_value={"target_volumes": {}}),
            patch.object(workflow, "built_inputs", return_value={}),
            patch.object(workflow, "overlay_inputs", return_value={}),
            patch.object(workflow, "nano_stub_inputs", return_value={}),
            patch.object(workflow.disk_ssh, "extract_payload", return_value={}),
            patch.object(workflow.trustcache, "missing_cdhashes", return_value=[]),
            patch.object(workflow.system_deploy, "USBRemote", return_value=fake),
            patch.object(workflow.role_apply, "verify_identity", side_effect=step("identity")),
            patch.object(workflow.system_deploy, "populate", side_effect=step("volumes")),
            patch.object(workflow.data_prepare, "prepare", side_effect=step("data")),
            patch.object(workflow.preboot_prepare, "prepare", side_effect=step("preboot")),
            patch.object(workflow.nano_stub_deploy, "stage", side_effect=step("nano")),
            patch.object(workflow.device_fixes, "stage", side_effect=step("resources")),
            patch.object(workflow.boot_overlays, "stage", side_effect=step("overlays")),
            patch.object(workflow.role_apply, "apply", side_effect=step("roles")),
            patch.object(workflow.data_migration, "stage", side_effect=step("migration")),
            patch.object(workflow.service_state, "reconcile", side_effect=step("services")),
            patch.object(workflow.activation_records, "verify_native_system_only",
                         side_effect=step("native_system", {"existing_xr26_volumes": [], "read_only": True})),
            patch.object(workflow.activation_records, "capture",
                         side_effect=step("activation_backup", {"files": {}})),
            patch.object(workflow.activation_records, "restore",
                         side_effect=step("activation_restore", {})),
        )
        with ExitStack() as stack:
            for active_patch in patches:
                stack.enter_context(active_patch)
            deploy = stack.enter_context(patch.object(
                workflow.ramdisk_deploy, "deploy_fixes",
                side_effect=[{"complete": True, "total_files": 218}, {}]))
            result = workflow.flash(self.config, loader=Path("loader"), irecovery=Path("irecovery"),
                                    ssh_key=Path("key"), execute=True, maintenance_ready=True,
                                    clean_activation=clean_activation)
        expected_order = ["identity", "native_system" if clean_activation else "activation_backup",
                          "volumes", "data", "preboot", "nano", "resources", "overlays", "roles", "migration", "services"]
        if not clean_activation:
            expected_order.append("activation_restore")
        self.assertEqual(order, expected_order)
        if clean_activation:
            self.assertEqual(result["activation_mode"], "clean")
            self.assertEqual(result["activation_status"], "pending_normal_activation")
            self.assertNotIn("activation_backup", result)
            self.assertNotIn("activation_restore", result)
            self.assertNotIn("capture_activation_records", result["completed"])
            self.assertNotIn("restore_activation_records", result["completed"])
            self.assertIn("verify_native_system", result["completed"])
            self.assertIn("leave_activation_to_setup", result["completed"])
            self.assertEqual(load(self.root / "xr26-inspector/flash-state.json")["activation_mode"], "clean")
        expected_stages = (self.root / "xr26-inspector/h11_stage", optional,
                           self.root / "xr26-inspector/timing_stage")
        self.assertEqual(deploy.call_args_list[0].kwargs["stage_dirs"], expected_stages)
        self.assertEqual(deploy.call_args_list[1].kwargs["stage_dirs"], expected_stages)
        self.assertEqual(fake.commands, ["/sbin/mount",
            "/sbin/mount_apfs /dev/disk1s6 /mnt11",
            "/usr/local/bin/xr26_fastcopy --umount /mnt11",
            "/sbin/fsck_apfs -q -y /dev/disk1s6",
            "/sbin/mount_apfs /dev/disk1s12 /mnt10",
            "/usr/local/bin/xr26_fastcopy --umount /mnt10",
            "/sbin/fsck_apfs -q -y /dev/disk1s12"])
        self.assertTrue(result["resumed_over_ssh"])
        self.assertIn("maintenance_ram_upload", result["completed"])
        self.assertTrue(result["awaiting_pwned_dfu_for_disk_boot"])
        self.assertTrue((self.root / "xr26-inspector/flash-state.json").exists())

    def test_activation_mode_cannot_change_after_possible_writes(self):
        for prior, requested in (("clean", False), ("preserve", True)):
            with self.subTest(prior=prior, requested=requested):
                save(self.root / "xr26-inspector/flash-state.json", {
                    "activation_mode": prior, "device_write_attempted": True,
                    "device_write_performed": None})
                with patch.object(workflow.system_deploy, "USBRemote") as remote:
                    with self.assertRaisesRegex(ValueError, "Cannot change activation mode"):
                        workflow.flash(self.config, loader=Path("loader"), irecovery=Path("irecovery"),
                                       ssh_key=Path("key"), execute=True, clean_activation=requested)
                    remote.assert_not_called()

    def test_source_bundle_firmware_must_match_selected_ipsws(self):
        bundle = self.root / "source-bundle"
        hashes = {"xr": "a" * 64, "ipad": "b" * 64, "phone": "c" * 64}
        save(bundle / "readback.json", {"iboot": {"source": {"input_ipsw_sha256": hashes["xr"]}},
                                        "firmware": [{"input_ipsw_sha256": hashes["ipad"]}]})
        workflow._verify_bundle_firmware(bundle, hashes)
        with self.assertRaisesRegex(ValueError, "固件来源"):
            workflow._verify_bundle_firmware(bundle, dict(hashes, ipad="d" * 64))

    def test_volume_cleanup_failure_does_not_report_no_writes_or_continue_to_data(self):
        def populate(*_):
            checkpoint = load(self.root / "xr26-inspector/flash-state.json")
            self.assertTrue(checkpoint["device_write_attempted"])
            self.assertIsNone(checkpoint["device_write_performed"])
            self.assertEqual(checkpoint["volume_population_status"], "in_progress")
            raise RuntimeError("copied system but volume unmount is busy")

        with patch.object(workflow, "audit", return_value={
                "xr": {"sha256": "a"}, "ipad": {"sha256": "b"}, "phone": {"sha256": "c"}}), patch.object(
                workflow.boot_transport, "validate_maintenance", return_value={"target": {"ECID": 123}}), patch.object(
                workflow.boot_transport, "validate_disk"), patch.object(
                workflow.system_plan, "plan_images", return_value={"target_volumes": {}}), patch.object(
                workflow, "built_inputs", return_value={}), patch.object(
                workflow, "overlay_inputs", return_value={}), patch.object(
                workflow, "nano_stub_inputs", return_value={}), patch.object(
                workflow.disk_ssh, "extract_payload", return_value={}), patch.object(
                workflow.trustcache, "missing_cdhashes", return_value=[]), patch.object(
                workflow.ramdisk_deploy, "deploy_fixes", return_value={"complete": True, "total_files": 218}), patch.object(
                workflow.system_deploy, "USBRemote", return_value=FakeRemote()), patch.object(
                workflow.role_apply, "verify_identity"), patch.object(
                workflow.activation_records, "capture", return_value={"files": {}}), patch.object(
                workflow.system_deploy, "populate", side_effect=populate), patch.object(
                workflow.data_prepare, "prepare") as data:
            with self.assertRaisesRegex(RuntimeError, "unmount is busy"):
                workflow.flash(self.config, loader=Path("loader"), irecovery=Path("irecovery"),
                               ssh_key=Path("key"), execute=True, maintenance_ready=True)
        checkpoint = load(self.root / "xr26-inspector/flash-state.json")
        self.assertIsNone(checkpoint["device_write_performed"])
        self.assertTrue(checkpoint["device_write_attempted"])
        self.assertEqual(checkpoint["volume_population_status"], "failed")
        self.assertEqual(checkpoint["failure"]["stage"], "populate_xr26_volumes")
        self.assertNotIn("populate_xr26_volumes", checkpoint["completed"])
        data.assert_not_called()

    def test_overlay_build_inputs_reject_tampering(self):
        from xr26_inspector.runtime_build import sha256
        folder = self.root / "overlays"
        folder.mkdir()
        files = {}
        for name in ("mount", "usermanagerd"):
            path = folder / name
            path.write_bytes(name.encode())
            files[name] = {"sha256": sha256(path)}
        save(folder / "build.json", {"files": files})
        self.assertEqual(len(workflow.overlay_inputs(self.root)), 2)
        (folder / "mount").write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "报告不符"):
            workflow.overlay_inputs(self.root)

    def test_make_custom_builds_firmware_content_without_boot_templates(self):
        images = {}
        for kind in ("ipad-os", "phone-os", "ipad-system", "phone-app"):
            path = self.root / (kind + ".dmg")
            path.write_bytes(kind.encode())
            images[kind] = path
        config = dict(self.config, xr="xr.ipsw", ipad="ipad.ipsw", phone="phone.ipsw")
        verified = {key: {"sha256": key} for key in ("xr", "ipad", "phone")}
        with patch.object(workflow, "audit", return_value=verified), patch.object(
                workflow.runtime_build, "build_runtime"), patch.object(
                workflow.role_helper_build, "build_helper", return_value={"sha256": "helper"}), patch.object(
                workflow.receive_build, "build", return_value={"sha256": "receiver"}), patch.object(
                workflow.image_mount, "mounted_os", return_value=nullcontext(self.root)), patch.object(
                workflow.components_build, "build_components"), patch.object(
                workflow.overlays_build, "build", return_value={"image_provenance": {"manifest_sha384_verified": True}}), patch.object(
                workflow.nano_stubs_build, "build", return_value={"files": {"BridgeReporting": {}, "NanoBackup": {}}}), patch.object(
                workflow.asset_stage, "stage_h11_assets", return_value={"count": 210}), patch.object(
                workflow.timing_assets, "stage_source", return_value={"count": 2}), patch.object(
                workflow.system_plan, "plan_images", return_value={"target_volumes": {}}), patch.object(
                workflow, "built_inputs", return_value={}), patch.object(
                workflow, "overlay_inputs", return_value={}), patch.object(
                workflow, "nano_stub_inputs", return_value={}):
            result = workflow.make_custom(config, None, source_dir=self.root, device_source=self.root,
                ipsw_tool=self.root / "missing-ipsw", image_paths=images)
        self.assertTrue(result["offline_prepared"])
        self.assertFalse(result["boot_candidates_ready"])
        with self.assertRaisesRegex(ValueError, "启动候选"):
            workflow.flash(config, loader=Path("loader"), irecovery=Path("irecovery"), ssh_key=Path("key"))


if __name__ == "__main__":
    unittest.main()
