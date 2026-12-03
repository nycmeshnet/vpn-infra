"""Run a kernel/ifupdown smoke test inside a disposable Linux mount and network namespace."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ansible/roles/vpn_mgt/module_utils"))
from test_reconcile import STALE_NAMES, specification
from vpn_reconcile import LEGACY_MARKER, MARKER, Reconciler


def main():
    if os.geteuid() != 0 or any(
        os.readlink(f"/proc/self/ns/{namespace}") == os.readlink(f"/proc/1/ns/{namespace}") for namespace in ("mnt", "net")
    ):
        sys.exit("Run this test as root inside a private mount and network namespace.")

    with tempfile.TemporaryDirectory() as directory:
        sources = {
            Path("/etc/network"): Path(directory) / "network",
            Path("/etc/wireguard"): Path(directory) / "wireguard",
            Path("/run/network"): Path(directory) / "state",
            Path("/run/lock"): Path(directory) / "lock",
        }
        for target, source in sources.items():
            source.mkdir(mode=0o700)
            subprocess.run(["mount", "--bind", str(source), str(target)], check=True)
        try:
            smoke()
        finally:
            for target in reversed(sources):
                subprocess.run(["umount", str(target)], check=True)


def smoke():
    reconciler = Reconciler()
    reconciler.interfaces_dir.mkdir()
    for phase in ("pre-up", "up", "down", "post-down"):
        (reconciler.etc / "network" / f"if-{phase}.d").mkdir()
    (reconciler.etc / "network/interfaces").write_text("source /etc/network/interfaces.d/*\n")
    test_key = reconciler.command("wg", "genkey").strip()
    peer_private = reconciler.command("wg", "genkey")
    peer_public = subprocess.run(["wg", "pubkey"], input=peer_private, text=True, capture_output=True, check=True).stdout.strip()

    def peer(name, address, port, **options):
        spec = specification(name, address, port, **options)
        spec["config"] = spec["config"].replace("synthetic-only-do-not-log", test_key).replace(f"synthetic-peer-key-{name}", peer_public)
        return spec

    first = peer("wgfirst", "10.70.250.1/31", 55501, endpoint="127.0.0.1:55503")
    second = peer("wgsecond", "10.70.250.3/31", 55502)
    peers = [first, second]
    assert reconciler.reconcile(peers, (), "apply", (), report_only=True)[1] is False
    assert reconciler.reconcile(peers, (), "apply", (), check_mode=True)[1] is True
    assert reconciler.links().keys() == {"lo"}
    assert reconciler.reconcile(peers, (), "apply", ())[1] is True
    assert reconciler.reconcile(peers, (), "apply", ())[1] is False

    first_ifindex = reconciler.links()["wgfirst"]["ifindex"]
    second_ifindex = reconciler.links()["wgsecond"]["ifindex"]
    reconciler.command("wg", "set", "wgfirst", "peer", peer_public, "endpoint", "127.0.0.1:55504")
    modified = peer("wgfirst", "10.70.250.5/31", 55501, mtu=1366, endpoint="127.0.0.1:55503")
    modified["config"] = modified["config"].replace("Keepalive = 25", "Keepalive = 0")
    assert reconciler.reconcile([modified, second], (), "apply", ())[1] is True
    assert reconciler.links()["wgfirst"]["ifindex"] == first_ifindex
    assert reconciler.links()["wgsecond"]["ifindex"] == second_ifindex
    assert "127.0.0.1:55504" in reconciler.command("wg", "show", "wgfirst", "endpoints")
    assert reconciler.reconcile([modified, second], (), "apply", ())[1] is False

    reconciler.clear_ifstate("wgfirst")
    assert "wgfirst" not in reconciler.state()
    assert reconciler.reconcile([modified, second], (), "apply", ())[1] is True
    assert reconciler.state()["wgfirst"] == "wgfirst"
    assert reconciler.links()["wgfirst"]["ifindex"] == first_ifindex
    reconciler.command("ifup", "--all")

    first_swapped = dict(modified, config=modified["config"].replace("55501", "55502"))
    second_swapped = dict(second, config=second["config"].replace("55502", "55501"))
    assert reconciler.reconcile([first_swapped, second_swapped], (), "apply", ())[1] is True
    assert reconciler.command("wg", "show", "wgfirst", "listen-port").strip() == "55502"
    assert reconciler.command("wg", "show", "wgsecond", "listen-port").strip() == "55501"
    assert reconciler.reconcile([first_swapped, second_swapped], (), "apply", ())[1] is False
    assert reconciler.reconcile([modified, second], (), "apply", ())[1] is True

    reconciler.command("ip", "link", "delete", "dev", "wgfirst")
    assert "wgfirst" in reconciler.state()
    assert reconciler.reconcile([modified, second], (), "apply", ())[1] is True
    assert "wgfirst" in reconciler.links()
    reconciler.command("ip", "link", "add", "dev", "wgmanual", "type", "wireguard")
    plan, changed = reconciler.reconcile([modified], (), "report", ())
    assert changed is False and plan.report["retained_live"] == ["wgmanual", "wgsecond"]
    assert reconciler.reconcile([modified], (), "apply", ())[1] is True
    assert reconciler.links().keys() == {"lo", "wgfirst", "wgmanual"}
    assert {name: value for name, value in reconciler.state().items() if name != "lo"} == {"wgfirst": "wgfirst"}
    assert not (reconciler.config_dir / "wgsecond.conf").exists()
    assert not (reconciler.interfaces_dir / "wgsecond").exists()
    assert reconciler.reconcile([modified], (), "apply", ())[1] is False

    for index, name in enumerate(STALE_NAMES):
        stale = peer(name, f"10.70.250.{11 + 2 * index}/31", 55510 + index)
        definition = stale["definition"].replace(MARKER, LEGACY_MARKER)
        config = stale["config"].removeprefix(f"{MARKER}\n")
        reconciler.persist(reconciler.interfaces_dir, name, definition, None)
        reconciler.persist(reconciler.config_dir, f"{name}.conf", config, None)
    # Invalid auto stanzas can fail networking startup even while valid links remain active.
    startup = subprocess.run(["ifup", "--all"], capture_output=True, check=False)
    assert startup.returncode != 0
    plan, changed = reconciler.reconcile([modified], (), "apply", STALE_NAMES)
    assert changed and {entry["name"] for entry in plan.report["remove"]} == set(STALE_NAMES)
    reconciler.command("ifup", "--all")
    assert reconciler.links().keys() == {"lo", "wgfirst", "wgmanual"}
    print("Linux WireGuard/ifupdown reconciliation passed")


if __name__ == "__main__":
    main()
