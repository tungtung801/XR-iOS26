"""Source-order regression guard for the maintenance diagnostic service.

This checks ordering only; it does not execute iOS code or validate live USB.
"""
import unittest
from pathlib import Path


class MaintenanceUSBStartupTests(unittest.TestCase):
    def test_usb_worker_starts_after_ram_guard_and_before_ssh_setup(self):
        source = (Path(__file__).resolve().parents[1] /
                  "src/xr26_inspector/device/xr26_maintenance_init.c").read_text()
        main = source.split("int main(int argc,char **argv)", 1)[1]
        guard = main.index('strncmp(root.f_mntfromname,"/dev/md",7)')
        spawn = main.index("posix_spawn(&usbchild,")
        setup = main.index("setup_root_ssh();")
        ssh = main.index("posix_spawn(&child,")
        self.assertLess(guard, spawn)
        self.assertLess(spawn, setup)
        self.assertLess(setup, ssh)
        self.assertEqual(main.count("posix_spawn(&usbchild,"), 1)
