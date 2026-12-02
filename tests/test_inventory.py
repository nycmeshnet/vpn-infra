import base64
import tempfile
import unittest
from pathlib import Path

from scripts.validate_inventory import (
    InventoryError,
    load_inventory,
    validate_inventory,
)

ALLOCATION = "10.70.249.0/24,10.70.250.0/24"


def peer(name="nickkmac", port=52000, address="10.70.249.38/31", key_byte=1, **options):
    return {
        "NAME": name, "PORT": port, "INTERFACE_ADDRESS": address,
        "PEER_PUBLIC_KEY": base64.b64encode(bytes([key_byte]) * 32).decode(), **options,
    }


class InventoryTests(unittest.TestCase):
    def validate(self, *peers):
        return "\n".join(validate_inventory({"wireguard_configs": list(peers)}, ALLOCATION))

    def test_duplicate_mac_and_router_name(self):
        errors = self.validate(peer(), peer(port=52001, address="10.70.249.40/31", key_byte=2))
        self.assertIn("duplicate NAME", errors)

    def test_duplicate_ports_and_keys(self):
        errors = self.validate(peer(), peer("second", address="10.70.249.40/31"))
        self.assertIn("duplicate PORT", errors)
        self.assertIn("duplicate PEER_PUBLIC_KEY", errors)

    def test_case_sensitive_names_and_boundary_length(self):
        self.assertEqual(self.validate(peer("Abcdefghijklm"), peer("abcdefghijklm", 65535, "10.70.249.40/31", 2)), "")
        for name in ("abcdefghijklmN", "node-one", "éé", "test\n", 123):
            with self.subTest(name=name):
                self.assertIn("NAME", self.validate(peer(name)))

    def test_invalid_numeric_fields(self):
        for field, values in {
            "PORT": (1024, 65536, "52000", 52000.0, True, None),
            "TX_LENGTH": (99, 1501, "1366"),
            "COST": (0, 65535, False),
            "PEER_PERSISTENT_KEEPALIVE": (-1, 65536, "off"),
            "BFD_MULTIPLIER": (0, 256, "5"),
        }.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    self.assertIn(field, self.validate(peer() | {field: value}))

    def test_key_encoding(self):
        valid = peer()["PEER_PUBLIC_KEY"]
        for invalid in (valid[:-1], f"{valid[:42]}B=", "@" + valid[1:], "AA==", "é" * 44):
            errors = self.validate(peer(PEER_PUBLIC_KEY=invalid))
            self.assertIn("PEER_PUBLIC_KEY", errors)
            self.assertNotIn(invalid, errors)

    def test_overlaps_include_first_entry_and_both_containment_orders(self):
        for address in ("10.70.249.36/30", "10.70.249.39/31", "10.70.249.39/32"):
            first, second = peer(), peer("second", 52001, address, 2)
            self.assertIn("overlaps", self.validate(first, second))
            self.assertIn("overlaps", self.validate(second, first))

    def test_prefix_and_allocation(self):
        for address in ("10.70.249.38", "10.70.249.38/255.255.255.254", "fd00::1/64", "10.70.249.38/33"):
            self.assertIn("explicit /prefix", self.validate(peer(address=address)))
        self.assertIn("outside the server allocation", self.validate(peer(address="10.70.249.38/23")))

    def test_neighbors(self):
        for address in ("10.70.249.38", "10.70.249.40", "garbage", "10.70.249.39/32", 0):
            self.assertIn("NEIGHBORS", self.validate(peer(NEIGHBORS=address)))
        self.assertEqual(self.validate(peer(NEIGHBORS="10.70.249.39")), "")
        for neighbor in ("10.70.249.36", "10.70.249.39"):
            self.assertIn("NEIGHBORS", self.validate(peer(address="10.70.249.38/30", NEIGHBORS=neighbor)))

    def test_optional_properties_and_allowed_ips_overlap(self):
        first = peer(PEER_ALLOWED_IPS="0.0.0.0/0, ::/0", PEER_PERSISTENT_KEEPALIVE=0,
                     BFD_ENABLE=True, BFD_INTERVAL="200ms", BFD_MULTIPLIER=5)
        for endpoint in ("vpn.example.org.:123", "localhost:65535", "192.0.2.1:1", "[2001:db8::1]:51820"):
            second = peer("second", 52001, "10.70.249.40/31", 2, PEER_ENDPOINT=endpoint)
            self.assertEqual(self.validate(first, second), "")
        for endpoint in ("abc", "999.2.3.4:2", "[::1]:65536", "::1:2", "example.org:0", "example.org bad:2"):
            self.assertIn("PEER_ENDPOINT", self.validate(peer(PEER_ENDPOINT=endpoint)))
        for allowed in ("10.0.0.0", "10.0.0.0/33", "0.0.0.0/0,", "::/0\n", ["::/0"]):
            self.assertIn("PEER_ALLOWED_IPS", self.validate(peer(PEER_ALLOWED_IPS=allowed)))
        for interval in ("0ms", "2ns", "5\nms", "5000s", -1):
            self.assertIn("BFD_INTERVAL", self.validate(peer(BFD_INTERVAL=interval)))
        self.assertIn("BFD_ENABLE", self.validate(peer(BFD_ENABLE="false")))

    def test_invalid_inventory_structure(self):
        for value in (None, [], {}, {"wireguard_configs": None}, {"wireguard_configs": []}):
            self.assertTrue(validate_inventory(value, ALLOCATION))
        self.assertIn("expected a mapping", self.validate("bad"))
        self.assertIn("missing NAME", self.validate({}))
        self.assertIn("unknown peer property", self.validate(peer(BOGUS=True)))
        self.assertTrue(validate_inventory({"wireguard_configs": [peer()], "other": 5}, ALLOCATION))
        self.assertTrue(validate_inventory({"wireguard_configs": [peer()], "wireguard_protected_interfaces": [None]}, ALLOCATION))

    def test_duplicate_keys_and_invalid_yaml_redact_values(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "inventory.yaml"
            for source, message in (
                ("wireguard_configs: []\nwireguard_configs: []\n", "duplicate YAML"),
                ("wireguard_configs:\n  - PORT: 5\n    PORT: 6\n", "duplicate YAML"),
                ("wireguard_configs: [bad-test-value\n", "invalid YAML"),
            ):
                path.write_text(source)
                with self.assertRaisesRegex(InventoryError, message) as error:
                    load_inventory(path)
                self.assertNotIn("bad-test-value", str(error.exception))
