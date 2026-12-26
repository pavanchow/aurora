import json
import tempfile
import unittest
from pathlib import Path

if __package__:
    from .prepare import measurements, prepare
else:
    from prepare import measurements, prepare


# eif_build 0.4.0 at c6ccc5c, --arch aarch64 --pcie --pcie-virtio.
EXPECTED = {
    "PCR0": "10cb4946fac0dcbfe19f163cb62cb172fb1538f921434098c161b8173fe2eaf5"
            "d8b66c3a62e713f5fd05b9f08380546e",
    "PCR1": "9699a403781421f97407da6b82f85a3d90894ac9ff343e376349d7fbc2c82187"
            "481db0caae2b3f7a82296c474c12512f",
    "PCR2": "21b9efbc184807662e966d34f390821309eeac6802309798826296bf3e8bec7c"
            "10edb30948c90ba67310f7b964fc500a",
    # Firecracker 1.19.0 EifImage with AWS EifReader on this fixture.
    "PCR6": "3ee1c41a4f599acc1b6b4eece09a5bba7cf5a22ab57842bac3d8e9a0d6afa8c9"
            "47012476a8abf104211c7dc98eefd98f",
}


class ImageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.kernel = root / "vmlinuz"
        self.initrd = root / "initrd"
        self.out = root / "pins"
        self.config = self.out / "sandbox.json"
        self.pcrs = self.out / "pcrs.json"
        kernel = bytearray(192)
        kernel[:2] = b"MZ"
        kernel[56:64] = b"ARM\x64\x40\0\0\0"
        kernel[64:70] = b"PE\0\0\x64\xaa"
        kernel[88:90] = b"\x0b\x02"
        kernel[156:158] = b"\x0a\0"
        self.kernel.write_bytes(kernel)
        self.initrd.write_bytes(b"initrd\0\xff\n")

    def prepare(self, check=False):
        prepare(self.kernel, self.initrd, self.out, check)

    def test_reference_measurements_and_launch(self):
        self.prepare()
        self.prepare(check=True)
        self.assertEqual(json.loads(self.pcrs.read_bytes()), EXPECTED)
        self.assertEqual(json.loads(self.config.read_bytes()), {
            "boot-source": {
                "kernel_image_path": "/run/aurora/vmlinuz",
                "initrd_path": "/run/aurora/initrd",
                "boot_args": "panic=1 initcall_blacklist=i8042_init",
            },
            "machine-config": {"vcpu_count": 1, "mem_size_mib": 2048},
            "enclave": {
                "direct_mode": False, "debug_mode": False, "cpu_overcommit": False,
                "cpu_accounting": False, "hotplug_mode": False,
            },
            "drives": [],
            "network-interfaces": [],
            "vsock": {"guest_cid": 16, "uds_path": "/run/aurora/v.sock", "dmb_size_mib": 16},
        })

    def test_refusal_control_keeps_production_pins(self):
        self.prepare()
        original = json.loads(self.config.read_bytes())
        prepare(self.kernel, self.initrd, self.out, control=True)
        self.prepare(check=True)
        other = json.loads((self.out / "other.json").read_bytes())
        self.assertNotEqual(other["PCR0"], EXPECTED["PCR0"])
        self.assertNotEqual(other["PCR1"], EXPECTED["PCR1"])
        self.assertEqual(other["PCR2"], EXPECTED["PCR2"])
        self.assertNotEqual(other["PCR6"], EXPECTED["PCR6"])
        original["boot-source"]["boot_args"] += " quiet"
        self.assertEqual(json.loads((self.out / "control.json").read_bytes()), original)
        (self.out / "other.json").write_bytes(self.pcrs.read_bytes())
        with self.assertRaisesRegex(ValueError, "other.json"):
            prepare(self.kernel, self.initrd, self.out, check=True, control=True)

    def test_launch_drift(self):
        self.prepare()
        original = self.config.read_bytes()
        changes = [
            ("boot-source", "boot_args", "console=ttyS0"),
            ("boot-source", "initrd_path", "/other/initrd"),
            ("machine-config", "vcpu_count", 2),
            ("machine-config", "mem_size_mib", 4096),
            ("vsock", "guest_cid", 3),
            ("vsock", "uds_path", "relative.sock"),
            (None, "drives", [{}]),
            (None, "network-interfaces", [{}]),
            (None, "enclave", None),
        ]
        changes.extend(("enclave", key, True) for key in json.loads(original)["enclave"])
        for section, key, value in changes:
            with self.subTest(section=section, key=key):
                altered = json.loads(original)
                target = altered[section] if section else altered
                target[key] = value
                self.config.write_text(json.dumps(altered, indent=2, sort_keys=True) + "\n")
                with self.assertRaisesRegex(ValueError, "sandbox.json"):
                    self.prepare(check=True)

    def test_both_files_measured_and_pins_preserved(self):
        self.prepare()
        for path in (self.kernel, self.initrd):
            with self.subTest(path=path.name):
                original = path.read_bytes()
                path.write_bytes(original + b"\0")
                changed = measurements(self.kernel, self.initrd)
                self.assertNotEqual(changed["PCR0"], EXPECTED["PCR0"])
                self.assertNotEqual(changed["PCR1"], EXPECTED["PCR1"])
                self.assertEqual(changed["PCR2"], EXPECTED["PCR2"])
                for check in (True, False):
                    with self.assertRaisesRegex(ValueError, "pcrs.json"):
                        self.prepare(check)
                self.assertEqual(json.loads(self.pcrs.read_bytes()), EXPECTED)
                path.write_bytes(original)

    def test_empty_initrd_and_wrong_kernel_format(self):
        original = self.kernel.read_bytes()
        for bad in (b"", b".eif", b"\x1f\x8b", original.replace(b"\x64\xaa", b"\x64\x86")):
            self.kernel.write_bytes(bad)
            with self.assertRaisesRegex(ValueError, "ARM64"):
                self.prepare()
        self.kernel.write_bytes(original)
        self.initrd.write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "initrd"):
            self.prepare()
        self.assertFalse(self.out.exists())

    def test_efi_zboot_wrapper_is_measured(self):
        kernel = bytearray(self.kernel.read_bytes())
        kernel[4:8] = b"zimg"
        kernel[56:60] = b"\xcd\x23\x82\x81"
        self.kernel.write_bytes(kernel)
        self.prepare()
        kernel[32] ^= 1
        self.kernel.write_bytes(kernel)
        with self.assertRaisesRegex(ValueError, "pcrs.json"):
            self.prepare(check=True)

    def test_impossible_input_sizes_and_non_files(self):
        with self.assertRaisesRegex(ValueError, "regular files"):
            measurements(self.kernel, self.kernel.parent)
        with self.initrd.open("wb") as stream:
            stream.truncate(2048 * 1024 * 1024)
        with self.assertRaisesRegex(ValueError, "guest memory"):
            self.prepare()

    def test_missing_pins_never_created_during_check(self):
        with self.assertRaises(FileNotFoundError):
            self.prepare(check=True)
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
