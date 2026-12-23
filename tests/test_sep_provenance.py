import hashlib
import json
import plistlib
from pathlib import Path
import tempfile
import unittest
import zipfile

from xr26_inspector.sep_provenance import audit


class SEPProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.workspace = Path(self.tmp.name)
        self.root = self.workspace / "xr26-inspector"
        self.ipsw = self.workspace / "xr.ipsw"
        self.native = b"synthetic SEP container"
        self.raw = b"synthetic raw SEP contents"
        self.packed = b"synthetic package"
        self.member = "Firmware/sep.im4p"
        self.sha = hashlib.sha256(self.native).hexdigest()
        self.sha384 = hashlib.sha384(self.native).hexdigest()
        self.raw_sha = hashlib.sha256(self.raw).hexdigest()
        self.manifest = {
            "ProductVersion": "18.7.12",
            "ProductBuildVersion": "22H390",
            "SupportedProductTypes": ["iPhone11,8"],
            "BuildIdentities": [{
                "Info": {"DeviceClass": "n841ap", "Variant": "Customer Erase Install (IPSW)"},
                "Manifest": {
                    "SEP": {"Info": {"Path": self.member}, "Digest": bytes.fromhex(self.sha384)},
                    "RestoreSEP": {"Info": {"Path": self.member}},
                },
            }],
        }
        self.make_ipsw()
        self.write("stock-boot-inputs/xr/RestoreSEP.im4p", self.native)
        self.write("stock-boot-inputs/xr/RestoreSEP.raw", self.raw)
        self.write_json("stock-boot-inputs/source-inputs.json", {
            "stock_inputs_verified": True,
            "roles": {"xr": {"build": "22H390", "components": {"RestoreSEP": {
                "member": self.member, "bytes": len(self.native), "verified_digest_key": "SEP",
                "sha256": self.sha, "sha384": self.sha384, "payload": {
                    "container_sha256": self.sha, "raw_sha256": self.raw_sha, "raw_bytes": len(self.raw),
                },
            }}}},
        })
        for folder in ("source-disk-bundle", "boot-candidate-v59"):
            self.write(folder + "/RestoreSEP.im4p", self.native)
            self.write(folder + "/RestoreSEP.bin", self.raw)
        self.write("boot-candidate-v59/ticketed/SEP.img4", self.packed)
        self.write_json("boot-candidate-v59/ticketed/packaging.json", {
            "final_containers_offline_verified": True,
            "target": {"ECID": "PRIVATE_IDENTIFIER"},
            "files": {"SEP.img4": {"bytes": len(self.packed),
                "sha256": hashlib.sha256(self.packed).hexdigest(),
                "payload_sha256": self.raw_sha}},
        })

    def make_ipsw(self):
        with zipfile.ZipFile(self.ipsw, "w") as archive:
            archive.writestr("BuildManifest.plist", plistlib.dumps(self.manifest))
            archive.writestr(self.member, self.native)

    def write(self, rel, data):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def write_json(self, rel, obj):
        self.write(rel, json.dumps(obj).encode())

    def test_matches_without_claiming_runtime_success(self):
        out = audit(self.ipsw, self.workspace)
        self.assertTrue(out["all_checks_passed"])
        self.assertFalse(out["runtime_sep_compatibility_verified"])
        self.assertFalse(out["activation_verified"])
        self.assertNotIn("PRIVATE_IDENTIFIER", json.dumps(out))

    def test_corrupt_candidate_isolated(self):
        self.write("boot-candidate-v59/RestoreSEP.bin", b"wrong")
        out = audit(self.ipsw, self.workspace)
        self.assertFalse(out["all_checks_passed"])
        self.assertFalse(out["checks"]["disk_candidate_raw_matches"])
        self.assertTrue(out["checks"]["staged_container_matches_ipsw"])

    def test_corrupt_packaged_container(self):
        self.write("boot-candidate-v59/ticketed/SEP.img4", b"wrong")
        self.assertFalse(audit(self.ipsw, self.workspace)["checks"]["packaged_container_matches_readback_report"])

    def test_reject_manifest_digest_mismatch(self):
        self.native = b"changed"
        self.make_ipsw()
        with self.assertRaises(ValueError):
            audit(self.ipsw, self.workspace)

    def test_reject_wrong_build(self):
        self.manifest["ProductBuildVersion"] = "wrong"
        self.make_ipsw()
        with self.assertRaises(ValueError):
            audit(self.ipsw, self.workspace)

    def test_reject_symlink_component(self):
        path = self.root / "boot-candidate-v59/RestoreSEP.bin"
        path.unlink()
        path.symlink_to(self.root / "stock-boot-inputs/xr/RestoreSEP.raw")
        with self.assertRaises(ValueError):
            audit(self.ipsw, self.workspace)


if __name__ == "__main__":
    unittest.main()
