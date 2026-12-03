import base64
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ansible/roles/vpn_mgt/module_utils"))
from vpn_reconcile import (
    LEGACY_MARKER,
    MARKER,
    ReconcileError,
    Reconciler,
    merge_bird,
    merge_firewall,
    same_wg_settings,
    wg_sections,
)

STALE_NAMES = ("wgbrookshomerouter", "wgjimmartinezlaptop", "wgjohnbphonelaptop", "wgmattbpineplains", "wgnn177sxt")
SYNTHETIC_KEY = "synthetic-only-do-not-log"


def specification(name="wgwanted", address="10.70.250.1/31", port=51820, mtu=1420, endpoint=""):
    definition = f"""{MARKER}
auto {name}
iface {name} inet static
        address {address}
        netmask 255.255.255.254
        pre-up ip link add $IFACE type wireguard
        pre-up wg setconf $IFACE /etc/wireguard/$IFACE.conf
        post-up ip link set $IFACE mtu {mtu}
        post-down ip link del $IFACE
"""
    config = f"""{MARKER}
[Interface]
PrivateKey = {SYNTHETIC_KEY}
ListenPort = {port}

# {name[2:]}
[Peer]
PublicKey = synthetic-peer-key-{name}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
"""
    if endpoint:
        config += f"Endpoint = {endpoint}\n"
    return {"name": name, "address": address, "mtu": mtu, "definition": definition, "config": config}


class SharedPolicyTests(unittest.TestCase):
    def test_wireguard_normalizes_private_key_before_comparing_runtime(self):
        raw = bytearray(range(1, 33))
        desired = specification()["config"].replace(SYNTHETIC_KEY, base64.b64encode(raw).decode("ascii"))
        raw[0] &= 248
        raw[31] = (raw[31] & 127) | 64
        current = specification()["config"].replace(SYNTHETIC_KEY, base64.b64encode(raw).decode("ascii"))
        self.assertTrue(same_wg_settings(current, desired))
        self.assertFalse(same_wg_settings(current, desired.replace("ListenPort = 51820", "ListenPort = 51821")))

    def test_include_only_the_retained_firewall_ports(self):
        base = """*filter
:INPUT DROP [0:0]
-A INPUT -p udp -m udp --dport 33434:33474 -j REJECT --reject-with icmp-port-unreachable
COMMIT
"""
        before = base.replace("-A INPUT", "-A INPUT -p udp -m state --state NEW --dport 51803 -j ACCEPT\n"
                              "-A INPUT -p udp -m state --state NEW --dport 51822 -j ACCEPT\n-A INPUT", 1)
        desired = base.replace("-A INPUT", "-A INPUT -p udp -m state --state NEW --dport 55555 -j ACCEPT\n-A INPUT", 1)
        merged = merge_firewall(desired, before, {51803})
        self.assertIn("--dport 51803 -j ACCEPT", merged)
        self.assertIn("--dport 55555 -j ACCEPT", merged)
        self.assertNotIn("--dport 51822 -j ACCEPT", merged)
        with self.assertRaises(ReconcileError):
            merge_firewall(desired, before.replace(":INPUT DROP", ":INPUT ACCEPT"), {51803})

    def test_preserve_held_bird_blocks_and_reject_an_ambiguous_selector(self):
        desired = """protocol bfd {
}
protocol ospf v2 {
    area 0 {
        interface "dummy*" {
            cost 10;
        };
    };
}
"""
        bfd = '        interface "wgsn3" {\n        interval 200ms;\n    };\n'
        ospf = '        interface "wgsn3" {\n            neighbors {\n                10.70.183.1;\n            };\n        };\n'
        previous = desired.replace("protocol bfd {\n", "protocol bfd {\n" + bfd).replace(
            '        interface "dummy*"', ospf + '        interface "dummy*"')
        previous += ospf.replace("wgsn3", "wgretired")
        merged = merge_bird(desired, previous, {"wgsn3"})
        self.assertIn(bfd, merged)
        self.assertIn(ospf, merged)
        self.assertNotIn("wgretired", merged)
        with self.assertRaises(ReconcileError):
            merge_bird(desired, previous.replace('"dummy*"', '"wg*"'), {"wgsn3"})


class FakeNetwork:
    """Run reconciliation against temporary files and modeled kernel/ifupdown state."""

    def __init__(self, root):
        self.reconciler = Reconciler(root=root, command=self.run)
        (root / "etc/network").mkdir(parents=True)
        self.state_path = self.reconciler.ifstate
        self.state_path.parent.mkdir(parents=True)
        (root / "run/lock").mkdir()
        self.links = {}
        self.configs = {}
        self.commands = []
        self.sync_contents = []
        self.listeners = ""
        self.fail_up = self.fail_down = self.noop_down = self.fail_sync = False

    def add_link(self, spec, *, kind="wireguard", state=True):
        name = spec["name"]
        ip, prefix = spec["address"].split("/")
        self.links[name] = {
            "ifname": name, "ifindex": len(self.links) + 1, "linkinfo": {"info_kind": kind},
            "mtu": spec["mtu"], "flags": ["UP"],
            "addr_info": [{"family": "inet", "local": ip, "prefixlen": int(prefix)}],
        }
        self.configs[name] = spec["config"]
        if state:
            self.record_state(name, True)

    @staticmethod
    def replace_port(content, port):
        previous = wg_sections(content)[0]["ListenPort"]
        return content.replace(f"ListenPort = {previous}", f"ListenPort = {port}")

    def record_state(self, name, present):
        state = self.reconciler.state()
        if present:
            state[name] = name
        else:
            state.pop(name, None)
        self.state_path.write_text("".join(f"{physical}={logical}\n" for physical, logical in sorted(state.items())))

    def run(self, *argv):
        if argv == ("ip", "-j", "-d", "address", "show"):
            return json.dumps(list(self.links.values()))
        if argv[:2] == ("wg", "showconf"):
            return self.configs[argv[-1]]
        if argv[0] == "ss":
            return self.listeners
        self.commands.append(argv)
        name = argv[-1]
        if argv[0] == "ifup":
            if "--no-scripts" in argv:
                self.record_state(name, True)
                return ""
            spec = specification(name)
            spec["config"] = (self.reconciler.config_dir / f"{name}.conf").read_text()
            self.add_link(spec)
            if self.fail_up:
                raise ReconcileError("ifup failed")
        elif argv[0] == "ifdown":
            if self.fail_down:
                raise ReconcileError("ifdown failed")
            self.record_state(name, False)
            if not self.noop_down and "/dev/null" not in argv:
                self.links.pop(name, None)
        elif argv[:3] == ("ip", "link", "delete"):
            self.links.pop(name)
        elif argv[:2] == ("wg", "set"):
            port = argv[-1] if argv[-1] != "0" else "59999"
            self.configs[argv[2]] = self.replace_port(self.configs[argv[2]], port)
        elif argv[:2] == ("wg", "syncconf"):
            path = Path(argv[-1])
            assert path.stat().st_mode & 0o777 == 0o600
            content = path.read_text()
            self.sync_contents.append(content)
            if self.fail_sync:
                raise ReconcileError("syncconf failed")
            self.configs[argv[2]] = content
        elif argv[:3] == ("ip", "link", "set"):
            link = self.links[argv[4]]
            if argv[5] == "mtu":
                link["mtu"] = int(argv[6])
            else:
                link["flags"].append("UP")
        elif argv[:2] == ("ip", "address"):
            local, prefix = argv[3].split("/")
            address = {"family": "inet", "local": local, "prefixlen": int(prefix)}
            entries = self.links[name]["addr_info"]
            if argv[2] == "replace":
                entries.append(address)
            else:
                entries.remove(address)
        else:
            raise AssertionError(argv)
        return ""


class ReconcileTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.network = FakeNetwork(Path(directory.name))
        self.role = self.network.reconciler
        self.desired = specification()
        self.definition = self.role.interfaces_dir / self.desired["name"]
        self.config = self.role.config_dir / f"{self.desired['name']}.conf"

    def files(self, spec, *, legacy=False, definition=True, config=True):
        name = spec["name"]
        if definition:
            self.role.interfaces_dir.mkdir(parents=True, exist_ok=True)
            content = spec["definition"].replace(MARKER, LEGACY_MARKER) if legacy else spec["definition"]
            self.write(self.role.interfaces_dir / name, content)
        if config:
            self.role.config_dir.mkdir(parents=True, exist_ok=True)
            content = spec["config"].removeprefix(f"{MARKER}\n") if legacy else spec["config"]
            self.write(self.role.config_dir / f"{name}.conf", content)

    @staticmethod
    def write(path, content):
        path.write_text(content)
        path.chmod(0o600)

    def reconcile(self, *, mode="apply", approved=(), protected=(), **options):
        return self.role.reconcile([self.desired], protected, mode, approved, **options)

    def healthy(self):
        self.files(self.desired)
        self.network.add_link(self.desired)

    def test_register_existing_owned_link_without_recreating_it(self):
        self.files(self.desired)
        self.network.add_link(self.desired, state=False)
        name = self.desired["name"]
        original = dict(self.network.links[name])
        self.assertTrue(self.reconcile(check_mode=True)[1])
        self.assertNotIn(name, self.role.state())
        self.assertTrue(self.reconcile()[1])
        self.assertEqual(self.role.state()[name], name)
        self.assertEqual(self.network.links[name], original)
        self.assertFalse(self.reconcile()[1])

    def test_bounce_preflights_ownership_before_touching_any_link(self):
        self.healthy()
        foreign = specification("wgforeign")
        self.files(foreign)
        self.write(self.role.interfaces_dir / "wgforeign", "iface wgforeign inet manual\n")
        self.network.add_link(foreign)
        plan, changed = self.role.bounce([self.desired, foreign])
        self.assertFalse(changed)
        self.assertEqual(plan.report["conflicts"], ["wgforeign"])
        self.assertEqual(self.network.commands, [])

    def test_five_sn3_stale_names_report_and_retire_without_ifdown(self):
        self.healthy()
        for name in STALE_NAMES:
            self.files(specification(name), legacy=True)
        report, changed = self.reconcile(mode="report")
        self.assertFalse(changed)
        self.assertCountEqual([entry["name"] for entry in report.report["remove"]], STALE_NAMES)
        self.assertTrue(report.report["removal_guard"])
        self.assertNotIn(SYNTHETIC_KEY, json.dumps(report.report))
        self.assertEqual(self.network.commands, [])
        plan, changed = self.reconcile()
        self.assertTrue(plan.blocked)
        self.assertFalse(changed)
        self.assertTrue(all((self.role.interfaces_dir / name).is_file() for name in STALE_NAMES))
        _, changed = self.reconcile(approved=STALE_NAMES)
        self.assertTrue(changed)
        self.assertEqual(sorted(path.name for path in self.role.interfaces_dir.iterdir()), ["wgwanted"])
        self.assertEqual(sorted(path.name for path in self.role.config_dir.iterdir()), ["wgwanted.conf"])
        self.assertEqual(self.network.commands, [])
        self.assertFalse(self.reconcile()[1])

    def test_retire_live_legacy_interface_and_clear_ifupdown_state(self):
        self.healthy()
        old = specification("wgretired")
        self.files(old, legacy=True)
        self.network.add_link(old)
        report, changed = self.reconcile()
        self.assertTrue(changed)
        self.assertEqual(report.report["remove"][0]["name"], "wgretired")
        self.assertNotIn("wgretired", self.network.links)
        self.assertEqual(self.role.state(), {"wgwanted": "wgwanted"})
        self.assertEqual(len(self.network.commands), 1)
        self.assertEqual(self.network.commands[0][:2], ("ifdown", "--force"))
        self.assertFalse((self.role.interfaces_dir / "wgretired").exists())

    def test_orphan_files_and_existing_state(self):
        self.healthy()
        self.files(specification("wgdefinition"), config=False, legacy=True)
        self.network.record_state("wgdefinition", True)
        orphan = specification("wgconfig")
        self.files(orphan, definition=False)
        self.network.add_link(orphan)
        self.files(specification("wguncertain"), definition=False, legacy=True)
        plan, _ = self.reconcile(approved=("wgconfig", "wgdefinition"))
        self.assertCountEqual([entry["name"] for entry in plan.report["remove"]], ["wgconfig", "wgdefinition"])
        self.assertTrue((self.role.config_dir / "wguncertain.conf").is_file())
        self.assertNotIn("wgconfig", self.network.links)
        self.assertNotIn("wgdefinition", self.role.state())
        self.assertIn(("ifdown", "--no-scripts", "--interfaces", "/dev/null", "wgdefinition"), self.network.commands)

    def test_runtime_only_manual_and_protected_links_are_preserved(self):
        self.healthy()
        for name in ("wgmanual", "wgruntime", "wgsn10", "wgsn11"):
            self.network.add_link(specification(name))
        self.files(specification("wgsn10"), legacy=True)
        self.write(self.role.interfaces_dir / "wgmanual", "# Managed by ansible\niface wgmanual inet static\n")
        os.symlink(self.config, self.role.config_dir / "wgsymlink.conf")
        self.write(self.role.interfaces_dir / "README", "manual data")
        plan, changed = self.reconcile(protected=("wgsn10", "wgsn11"), approved=("wgsn10", "wgsn11"))
        self.assertFalse(changed)
        self.assertEqual(plan.report["retained_live"], ["wgmanual", "wgruntime", "wgsn10", "wgsn11"])
        self.assertEqual(len(self.network.links), 5)
        self.assertEqual(self.network.commands, [])
        self.assertTrue((self.role.config_dir / "wgsymlink.conf").is_symlink())
        self.assertEqual((self.role.interfaces_dir / "README").read_text(), "manual data")

    def test_unmanaged_desired_collision_blocks_additions_and_retirements(self):
        previous = specification("wgretired")
        self.files(previous)
        self.write(self.role.interfaces_dir / "custom", "iface wgwanted inet manual\n")
        plan, changed = self.reconcile()
        self.assertTrue(plan.blocked)
        self.assertEqual(plan.report["conflicts"], ["wgwanted"])
        self.assertFalse(changed)
        self.assertEqual(self.network.commands, [])
        self.assertTrue((self.role.interfaces_dir / "wgretired").exists())

    def test_empty_and_duplicate_inventory_cannot_delete(self):
        self.files(specification("wgretired"))
        for peers in ([], [self.desired, self.desired]):
            with self.assertRaisesRegex(ReconcileError, "empty inventory or invalid or duplicate"):
                self.role.reconcile(peers, (), "apply", ("wgretired",))
        self.assertTrue((self.role.interfaces_dir / "wgretired").is_file())

    def test_report_only_check_mode_and_cleanup_off(self):
        self.files(specification("wgretired"))
        report, changed = self.reconcile(report_only=True)
        self.assertFalse(changed)
        check, changed = self.reconcile(check_mode=True)
        self.assertTrue(changed)
        self.assertEqual(report.report, check.report)
        self.assertEqual(self.network.commands, [])
        self.assertFalse(self.definition.exists())
        self.assertFalse(self.role.lock.exists())
        off, _ = self.reconcile(mode="off", report_only=True)
        self.assertEqual(off.report["remove"], [])
        self.assertEqual(off.report["preserve"][0]["name"], "wgretired")

    def test_restore_missing_with_unchanged_files_even_with_stale_ifstate(self):
        self.files(self.desired)
        self.network.record_state("wgwanted", True)
        plan, changed = self.reconcile()
        self.assertTrue(changed)
        self.assertEqual(plan.report["create"], [{"name": "wgwanted", "changes": ["bring_up"]}])
        self.assertEqual([args[0] for args in self.network.commands], ["ifdown", "ifup"])
        self.assertFalse(self.reconcile()[1])
        self.assertEqual(len(self.network.commands), 2)

    def test_hold_allows_unrelated_changes_and_blocks_its_own_port(self):
        self.healthy()
        protected = specification("wgsn10", port=51810)
        self.network.add_link(protected)
        colliding = specification(port=51810)
        plan, changed = self.role.reconcile([colliding], ("wgsn10",), "apply", ())
        self.assertFalse(changed)
        self.assertTrue(plan.blocked)
        self.assertIn("51810 is held by wgsn10", plan.report["conflicts"][0])
        self.assertEqual(self.network.commands, [])
        compatible = specification(port=51899)
        self.network.listeners = "UNCONN 0 0 0.0.0.0:51899 0.0.0.0:*"
        plan, changed = self.role.reconcile([compatible], ("wgsn10",), "apply", ())
        self.assertFalse(changed)
        self.assertIn("51899 is held by another listener", plan.report["conflicts"][0])
        self.network.listeners = ""
        self.assertTrue(self.role.reconcile([compatible], ("wgsn10",), "apply", ())[1])

    def test_chained_port_moves_and_swaps(self):
        self.healthy()
        second = specification("wgsecond", port=51821)
        self.files(second)
        self.network.add_link(second)
        first_new, second_new = specification(port=51821), specification("wgsecond", port=51822)
        self.assertTrue(self.role.reconcile([first_new, second_new], (), "apply", ())[1])
        self.assertEqual([command[2] for command in self.network.commands if command[:2] == ("wg", "syncconf")],
                         ["wgsecond", "wgwanted"])
        self.network.commands.clear()
        swapped = [specification(port=51822), specification("wgsecond", port=51821)]
        self.assertTrue(self.role.reconcile(swapped, (), "apply", ())[1])
        self.assertEqual(self.network.commands[0], ("wg", "set", "wgsecond", "listen-port", "0"))
        self.assertFalse(self.role.reconcile(swapped, (), "apply", ())[1])

    def test_rename_restores_previous_live_peer_when_new_ifup_fails(self):
        self.healthy()
        replacement = specification("wgreplacement", port=51820)
        replacement["config"] = replacement["config"].replace("synthetic-peer-key-wgreplacement", "synthetic-peer-key-wgwanted")
        run = self.role.command

        def fail_new(*args):
            if args[0] == "ifup" and args[-1] == "wgreplacement":
                raise ReconcileError("replacement failed")
            return run(*args)

        self.role.command = fail_new
        with self.assertRaisesRegex(ReconcileError, "replacement failed"):
            self.role.reconcile([replacement], (), "apply", ())
        self.assertIn("wgwanted", self.network.links)
        self.assertTrue(self.definition.exists())
        self.assertFalse((self.role.interfaces_dir / "wgreplacement").exists())
        self.role.command = run
        self.assertTrue(self.role.reconcile([replacement], (), "apply", ())[1])
        self.assertNotIn("wgwanted", self.network.links)
        self.assertFalse(self.definition.exists())

    def test_legacy_marker_upgrade_preserves_runtime(self):
        self.files(self.desired, legacy=True)
        self.network.add_link(self.desired)
        self.assertTrue(self.reconcile()[1])
        self.assertEqual(self.network.commands, [])
        self.assertTrue(self.config.read_text().startswith(MARKER))
        self.assertTrue(self.definition.read_text().startswith(MARKER))
        self.assertFalse(self.reconcile()[1])

    def test_apply_wireguard_mtu_and_address_drift_to_one_peer_without_bounce(self):
        self.healthy()
        endpoint = "192.0.2.10:51820"
        self.network.configs["wgwanted"] += f"Endpoint = {endpoint}\n"
        self.desired = specification(address="10.70.250.5/31", mtu=1366, port=51899)
        other = specification("wgother", "10.70.250.3/31")
        self.files(other)
        self.network.add_link(other)
        plan, changed = self.role.reconcile([self.desired, other], (), "apply", ())
        self.assertTrue(changed)
        self.assertEqual(plan.report["unchanged"], ["wgother"])
        self.assertFalse(any("wgother" in args or args[0].startswith("if") for args in self.network.commands))
        self.assertNotIn("Endpoint", self.network.sync_contents[0])
        self.assertFalse(self.role.reconcile([self.desired, other], (), "apply", ())[1])

    def test_sync_failure_leaves_previous_endpoint_for_retry(self):
        self.healthy()
        self.desired = specification(endpoint="vpn.example.org:51820")
        self.network.fail_sync = True
        with self.assertRaisesRegex(ReconcileError, "syncconf failed"):
            self.reconcile()
        self.assertNotIn("Endpoint", self.config.read_text())
        self.assertEqual(list(self.role.config_dir.glob(".vpn-mgt-*")), [])
        self.network.fail_sync = False
        self.assertTrue(self.reconcile()[1])
        self.assertIn("Endpoint = vpn.example.org:51820", self.config.read_text())
        device, peers = wg_sections(self.network.configs["wgwanted"])
        self.assertEqual(device["ListenPort"], "51820")
        self.assertEqual(peers[0]["Endpoint"], "vpn.example.org:51820")
        self.assertFalse(self.reconcile()[1])

    def test_ifdown_failure_or_remaining_runtime_keeps_persistent_files(self):
        self.healthy()
        old = specification("wgretired")
        self.files(old)
        self.network.add_link(old)
        self.network.fail_down = True
        with self.assertRaisesRegex(ReconcileError, "ifdown failed"):
            self.reconcile()
        self.network.fail_down = False
        self.network.noop_down = True
        with self.assertRaisesRegex(ReconcileError, "still in the kernel"):
            self.reconcile()
        self.assertTrue((self.role.interfaces_dir / "wgretired").is_file())
        self.assertTrue((self.role.config_dir / "wgretired.conf").is_file())

    def test_partial_ifup_failure_is_explicit_and_retryable(self):
        self.network.fail_up = True
        with self.assertRaisesRegex(ReconcileError, "ifup failed"):
            self.reconcile()
        self.assertTrue(self.definition.is_file())
        self.assertTrue(self.config.is_file())
        self.assertEqual(self.network.links, {})
        self.network.fail_up = False
        self.assertTrue(self.reconcile()[1])
        self.assertFalse(self.reconcile()[1])

    def test_subprocess_errors_do_not_include_output(self):
        from vpn_reconcile import run

        with patch("vpn_reconcile.subprocess.run") as command:
            command.return_value.returncode = 1
            command.return_value.stderr = SYNTHETIC_KEY
            with self.assertRaisesRegex(ReconcileError, "exit 1") as error:
                run("wg", "showconf", "wgwanted")
            self.assertNotIn(SYNTHETIC_KEY, str(error.exception))
