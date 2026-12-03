"""Discovery, planning and application for the vpn_mgt ifupdown/WireGuard role."""

from __future__ import annotations

import base64
import binascii
import fcntl
import json
import os
import re
import stat
import subprocess
import tempfile
import time
from contextlib import nullcontext
from dataclasses import dataclass
from fnmatch import fnmatchcase
from ipaddress import ip_network
from pathlib import Path

MARKER = "# Managed by NYC Mesh vpn-infra (vpn_mgt)"
LEGACY_MARKER = "# Managed by ansible"
VPN_NAME = re.compile(r"wg[A-Za-z0-9]{2,13}")
LEGACY_NAME = re.compile(r"wg[A-Za-z0-9]+")
STANZA = re.compile(r"^\s*iface[ \t]+(\S+)[ \t]+(\S+)[ \t]+(\S+)", re.MULTILINE)
VPN_PORT_RULE = re.compile(r"^-A INPUT -p udp -m state --state NEW --dport (\d+) -j ACCEPT$", re.MULTILINE)
BIRD_PEER = re.compile(r'^[ \t]+interface "([^"]+)" \{(?:[^{}]|\{[^{}]*\})*\};[ \t]*\n', re.MULTILINE)


class ReconcileError(Exception):
    pass


def run(*args):
    """Keep child output private, including ifup hooks and wg showconf."""
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=60, check=False)
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        raise ReconcileError(f"could not run {args[0]} for {args[-1]}") from None
    if result.returncode:
        raise ReconcileError(f"{args[0]} failed for {args[-1]} (exit {result.returncode})")
    return result.stdout


def fingerprint(metadata):
    return (
        metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_uid,
        metadata.st_gid, metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns,
    )


def kind(link):
    return link.get("linkinfo", {}).get("info_kind")


@dataclass
class File:
    path: Path
    metadata: os.stat_result
    content: str = ""

    @classmethod
    def read(cls, path):
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            return None
        content = ""
        if stat.S_ISREG(metadata.st_mode):
            # O_NOFOLLOW keeps ownership checks from dereferencing a symlink.
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
                if fingerprint(os.fstat(stream.fileno())) != fingerprint(metadata):
                    raise ReconcileError("a configuration file changed during discovery; rerun reconciliation")
                content = stream.read(1024 * 1024 + 1).decode("utf-8", errors="replace")
                if len(content) > 1024 * 1024:
                    raise ReconcileError("a configuration file exceeds the 1 MiB discovery limit")
        return cls(path, metadata, content)

    def has_marker(self, marker):
        return self.content.splitlines()[:1] == [marker]

    def matches(self, desired):
        return self.content == desired and stat.S_IMODE(self.metadata.st_mode) == 0o600 and (
            self.metadata.st_uid, self.metadata.st_gid
        ) == (os.geteuid(), os.getegid())

    def ensure_unchanged(self):
        if fingerprint(self.path.lstat()) != fingerprint(self.metadata):
            raise ReconcileError(f"{self.path.name} changed during reconciliation; rerun")


def directory_files(directory):
    if not os.path.lexists(directory):
        return {}
    if directory.is_symlink() or not directory.is_dir():
        raise ReconcileError(f"{directory.name} must be a real configuration directory")
    return {path.name: file for path in sorted(directory.iterdir()) if (file := File.read(path)) is not None}


def owns_definition(file, name):
    if not file or STANZA.findall(file.content) != [(name, "inet", "static")]:
        return False
    if file.has_marker(MARKER):
        return True
    lines = {line.strip() for line in file.content.splitlines()}
    return file.has_marker(LEGACY_MARKER) and {
        f"auto {name}", "pre-up ip link add $IFACE type wireguard",
        "pre-up wg setconf $IFACE /etc/wireguard/$IFACE.conf", "post-down ip link del $IFACE",
    } <= lines


def wg_sections(content):
    device, peers = {}, []
    section = device
    for line in content.splitlines():
        line = line.partition("#")[0].strip()
        if line == "[Peer]":
            section = {}
            peers.append(section)
        elif "=" in line:
            key, value = line.split("=", 1)
            section[key.strip()] = value.strip()
    return device, peers


def owns_config(file, name, definition_owned):
    if not file:
        return False
    if file.has_marker(MARKER):
        return True
    if not definition_owned or f"# {name[2:]}" not in file.content.splitlines():
        return False
    device, peers = wg_sections(file.content)
    return device.keys() == {"PrivateKey", "ListenPort"} and len(peers) == 1 and (
        {"PublicKey", "AllowedIPs", "PersistentKeepalive"} <= peers[0].keys()
        <= {"PublicKey", "AllowedIPs", "PersistentKeepalive", "Endpoint"}
    )


def same_wg_settings(current, desired):
    current_device, current_peers = wg_sections(current)
    desired_device, desired_peers = wg_sections(desired)
    # WireGuard clears/sets the scalar's fixed bits when storing the private key.
    # Compare the stored representation even for keys supplied outside wg genkey.
    private_key = desired_device.get("PrivateKey", "")
    try:
        scalar = bytearray(base64.b64decode(private_key, validate=True))
    except binascii.Error:
        scalar = None
    if scalar and len(scalar) == 32 and any(scalar):
        scalar[0] &= 248
        scalar[31] = (scalar[31] & 127) | 64
        desired_device["PrivateKey"] = base64.b64encode(scalar).decode("ascii")
    if current_device != desired_device or len(current_peers) != 1:
        return False

    def settings(peer):
        allowed = {ip_network(net.strip(), strict=False) for net in peer.get("AllowedIPs", "").split(",") if net.strip()}
        return peer.get("PublicKey"), peer.get("PresharedKey"), allowed, peer.get("PersistentKeepalive", "0")

    return settings(current_peers[0]) == settings(desired_peers[0])


def stale_endpoint(current, persistent, desired):
    _, desired_peers = wg_sections(desired)
    endpoint = desired_peers[0].get("Endpoint")
    if not endpoint:
        return False
    _, current_peers = wg_sections(current)
    _, old_peers = wg_sections(persistent)
    key = desired_peers[0]["PublicKey"]
    return not any(p.get("PublicKey") == key and p.get("Endpoint") == endpoint for p in old_peers) or (
        not any(p.get("PublicKey") == key and p.get("Endpoint") for p in current_peers)
    )


def addresses(link):
    return {
        f"{address['local']}/{address['prefixlen']}" for address in link.get("addr_info", [])
        if address["family"] == "inet"
    }


@dataclass
class Interface:
    name: str
    definition: File | None
    config: File | None
    link: dict
    ifstate: str | None
    owned_definition: bool
    owned_config: bool
    foreign_definition: bool

    @property
    def conflict(self):
        return (
            self.foreign_definition or (self.definition and not self.owned_definition)
            or (self.link and kind(self.link) != "wireguard")
            or (self.ifstate is not None and self.ifstate != self.name)
        )


@dataclass
class Plan:
    report: dict
    desired: list
    removals: list
    blocked: bool
    renames: dict | None = None
    retained: list | None = None


def merge_firewall(desired, current, ports):
    # The managers of both configurations use the same filter layout. Protect
    # custom policy by refusing to guess what an unknown rule admits.
    def base_rules(text):
        rules = VPN_PORT_RULE.sub("", text)
        rules = re.sub(r"(?<=^-A INPUT -s 10\.70\.90\.53/32 -d )[0-9./]+(?= -j ACCEPT$)",
                       "<management-address>", rules, flags=re.MULTILINE)
        rules = re.sub(r"(?<=^-A FORWARD -d )[0-9./]+(?= -j ACCEPT$)", "<vpn-range>", rules, flags=re.MULTILINE)
        return [line.strip() for line in rules.splitlines() if line.strip() and not line.startswith("#")]

    if base_rules(current) != base_rules(desired):
        raise ReconcileError("existing IPv4 firewall layout differs from the role's filter layout")
    previous = {int(port) for port in VPN_PORT_RULE.findall(current)}
    configured = {int(port) for port in VPN_PORT_RULE.findall(desired)}
    extra = sorted((ports & previous) - configured)
    anchor = "-A INPUT -p udp -m udp --dport 33434:33474"
    return desired.replace(anchor, "".join(f"-A INPUT -p udp -m state --state NEW --dport {port} -j ACCEPT\n"
                                          for port in extra) + anchor, 1)


def merge_bird(desired, current, names):
    held = {}
    boundaries = [match.start() for match in re.finditer(r"(?m)^protocol (?:bfd|ospf v2) \{", current)]
    if len(boundaries) != 2 or not current.startswith("protocol bfd", boundaries[0]):
        raise ReconcileError("existing BIRD configuration has an unexpected BFD or OSPF layout")
    for match in BIRD_PEER.finditer(current):
        name = match[1]
        if name in names:
            if match.start() < boundaries[0]:
                raise ReconcileError(f"unexpected placement of the BIRD definition for {name}")
            protocol = "bfd" if match.start() < boundaries[1] else "ospf"
            if (protocol, name) in held:
                raise ReconcileError(f"multiple BIRD definitions for {name}")
            held[protocol, name] = match[0]
    remainder = BIRD_PEER.sub(lambda match: "" if match[1] in names else match[0], current)
    remainder = re.sub(r"(?m)#.*$", "", remainder)
    selectors = re.findall(r'^\s*interface\s+([^\n{]+)', remainder, re.MULTILINE)
    if re.search(r"(?m)^\s*include\s", remainder) or any(
        fnmatchcase(name, pattern) for name in names
        for selector in selectors for pattern in re.findall(r'"([^"]+)"', selector)
    ) or any(re.search(rf"\b{re.escape(name)}\b", remainder) for name in names):
        raise ReconcileError("existing BIRD configuration has additional directives that can match retained interfaces")
    bfd = "".join(block for (protocol, _), block in sorted(held.items()) if protocol == "bfd")
    ospf = "".join(block for (protocol, _), block in sorted(held.items()) if protocol == "ospf")
    return desired.replace("protocol bfd {\n", "protocol bfd {\n" + bfd, 1).replace(
        '        interface "dummy*" {\n', ospf + '        interface "dummy*" {\n', 1
    )


class Reconciler:
    def __init__(self, root=Path("/"), command=run):
        self.etc = root / "etc"
        self.interfaces_dir = self.etc / "network/interfaces.d"
        self.config_dir = self.etc / "wireguard"
        self.ifstate = root / "run/network/ifstate"
        self.lock = root / "run/lock/vpn-mgt-reconcile.lock"
        self.command = command

    def links(self):
        return {item["ifname"]: item for item in json.loads(self.command("ip", "-j", "-d", "address", "show"))}

    def state(self):
        # Reading ifstate avoids ifquery creating/locking state on a report run.
        try:
            lines = self.ifstate.read_text().splitlines()
        except FileNotFoundError:
            return {}
        return dict(line.split("=", 1) for line in lines if "=" in line)

    def discover(self, desired, protected):
        definitions = directory_files(self.interfaces_dir)
        configs = {name[:-5]: file for name, file in directory_files(self.config_dir).items() if name.endswith(".conf")}
        live, state = self.links(), self.state()
        references = {}
        main = File.read(self.etc / "network/interfaces")
        for file in [*definitions.values(), *([main] if main else [])]:
            text = file.content
            if stat.S_ISLNK(file.metadata.st_mode):
                target = file.path.resolve()
                if target.is_file():
                    text = File.read(target).content
            for name, _, _ in STANZA.findall(text):
                references.setdefault(name, set()).add(file.path)
        names = set(desired) | set(protected) | {name for name in live if kind(live[name]) == "wireguard"}
        names |= {name for name in definitions.keys() | configs.keys() | references.keys() | state.keys()
                  if LEGACY_NAME.fullmatch(name)}
        for name in sorted(names):
            definition, config = definitions.get(name), configs.get(name)
            owned_definition = bool(LEGACY_NAME.fullmatch(name) and owns_definition(definition, name))
            owned_config = bool(LEGACY_NAME.fullmatch(name) and owns_config(config, name, owned_definition))
            yield Interface(
                name, definition, config, live.get(name, {}), state.get(name), owned_definition, owned_config,
                bool(references.get(name, set()) - {self.interfaces_dir / name}),
            )

    def plan(self, specifications, protected, mode, approved):
        # The CLI performs full schema validation; reject empty or ambiguous input here too.
        desired = {item["name"]: item for item in specifications}
        if not desired or len(desired) != len(specifications) or any(not VPN_NAME.fullmatch(name) for name in desired):
            raise ReconcileError("refusing reconciliation with an empty inventory or invalid or duplicate interface names")
        report = {key: [] for key in ("create", "update", "remove", "preserve", "unchanged", "conflicts", "retained_live")}
        removals, changes, retained = [], [], []
        interfaces = list(self.discover(desired, protected))
        for iface in interfaces:
            name = iface.name
            if name in desired:
                if iface.conflict or (iface.config and not iface.owned_config) or (
                    (iface.link or iface.ifstate) and not (iface.owned_definition or iface.owned_config)
                ):
                    report["conflicts"].append(name)
                    continue
                spec = desired[name]
                changes_for_peer = self.desired_changes(iface, spec)
                if changes_for_peer:
                    changes.append((iface, spec, changes_for_peer))
                else:
                    report["unchanged"].append(name)
                continue
            owned = iface.owned_definition or iface.owned_config
            if name in protected or iface.conflict or (iface.config and not iface.owned_config) or not owned:
                reason = "protected" if name in protected else "ownership uncertain or unmanaged"
                report["preserve"].append({"name": name, "reason": reason, "live": bool(iface.link)})
                if kind(iface.link) == "wireguard":
                    report["retained_live"].append(name)
                if kind(iface.link) == "wireguard" or (iface.owned_config and iface.owned_definition):
                    retained.append(iface)
                continue
            if mode != "off":
                report["remove"].append({
                    "name": name, "live": bool(iface.link), "ifupdown_state": iface.ifstate is not None,
                    "definition": iface.owned_definition, "wireguard_config": iface.owned_config,
                })
            else:
                report["preserve"].append({"name": name, "reason": "cleanup off", "live": bool(iface.link)})
            if mode == "apply":
                removals.append(iface)
            else:
                if iface.link or (iface.owned_config and iface.owned_definition):
                    retained.append(iface)
                if iface.link:
                    report["retained_live"].append(name)

        for iface, spec, peer_changes in changes:
            action = "update" if iface.link else "create"
            report[action].append({"name": iface.name, "changes": peer_changes})

        limit = max(1, (len(desired) + len(report["remove"])) // 10)
        unapproved = [item["name"] for item in report["remove"] if item["name"] not in approved]
        report["removal_limit"] = limit
        report["removal_guard"] = len(unapproved) > limit
        blocked = bool(report["conflicts"]) or (mode == "apply" and report["removal_guard"])
        if blocked:
            return Plan(report, changes, removals, True)
        renames = self.find_renames(changes, removals, report["conflicts"])
        for target, source in renames.items():
            if source.link and not (source.owned_definition and source.owned_config and VPN_NAME.fullmatch(source.name)):
                report["conflicts"].append(f"{source.name}: cannot safely restore the source of rename to {target}")
        ordered = self.order_port_moves(changes, interfaces, removals, renames, report["conflicts"])
        report["temporary_ports"] = [iface.name for iface, _, flags in ordered if flags == ["temporary_port"]]
        report["rename"] = [{"from": source.name, "to": target} for target, source in renames.items()]
        return Plan(report, ordered, removals, bool(report["conflicts"]), renames, retained)

    def shared_policy(self, policy, retained):
        if retained:
            names = {iface.name for iface in retained}
            ports = set()
            for iface in retained:
                contents = []
                if iface.owned_config:
                    contents.append(iface.config.content)
                if iface.link:
                    contents.append(self.command("wg", "showconf", iface.name))
                for content in contents:
                    device, _ = wg_sections(content)
                    if device.get("ListenPort"):
                        ports.add(int(device["ListenPort"]))
            firewall = File.read(self.etc / "iptables/rules.v4")
            bird = File.read(self.etc / "bird/bird.conf")
            try:
                if not all(file and stat.S_ISREG(file.metadata.st_mode) for file in (firewall, bird)):
                    raise ReconcileError("a previous regular firewall or BIRD configuration is missing")
                policy = {
                    "firewall": merge_firewall(policy["firewall"], firewall.content, ports),
                    "bird": merge_bird(policy["bird"], bird.content, names),
                }
            except ReconcileError as error:
                raise ReconcileError(f"cannot safely preserve {', '.join(sorted(names))}: {error}") from None
        for name, argv in (("firewall", ("/sbin/iptables-restore", "--test")), ("bird", ("/usr/sbin/bird", "-p", "-c"))):
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.lock.parent) as temporary:
                temporary.write(policy[name])
                temporary.flush()
                self.command(*argv, temporary.name)
        return policy

    def find_renames(self, changes, removals, conflicts):
        replacements = {wg_sections(spec["config"])[1][0]["PublicKey"]: iface.name
                        for iface, spec, _ in changes if not iface.link}
        if not replacements:
            return {}
        renames = {}
        for source in removals:
            content = (self.command("wg", "showconf", source.name) if source.link
                       else source.config.content if source.config else "")
            _, peers = wg_sections(content)
            target = replacements.get(peers[0].get("PublicKey")) if len(peers) == 1 else None
            if target:
                if target in renames:
                    conflicts.append(f"{target}: multiple retirement candidates match this rename")
                renames[target] = source
        return renames

    def order_port_moves(self, changes, interfaces, removals, renames, conflicts):
        pending = {iface.name: (iface, spec, flags) for iface, spec, flags in changes
                   if "listen_port" in flags or "bring_up" in flags}
        if not pending:
            return changes
        old_names = {source.name: target for target, source in renames.items()}
        retired = {iface.name for iface in removals} - old_names.keys()
        occupied = {}
        wireguard_ports = set()
        for iface in interfaces:
            if kind(iface.link) == "wireguard":
                device, _ = wg_sections(self.command("wg", "showconf", iface.name))
                if device.get("ListenPort"):
                    port = int(device["ListenPort"])
                    wireguard_ports.add(port)
                    if iface.name not in retired:
                        occupied[port] = old_names.get(iface.name, iface.name)
        other_listeners = set()
        for line in self.command("ss", "-H", "-l", "-u", "-n").splitlines():
            port = line.split()[3].rsplit(":", 1)[-1]
            if port.isdecimal() and int(port) not in wireguard_ports:
                other_listeners.add(int(port))
        targets = {name: int(wg_sections(spec["config"])[0]["ListenPort"])
                   for name, (_, spec, _) in pending.items()}
        for name, port in targets.items():
            holder = occupied.get(port)
            if holder and holder != name and holder not in pending:
                conflicts.append(f"{name}: UDP port {port} is held by {holder}")
            elif port in other_listeners:
                conflicts.append(f"{name}: UDP port {port} is held by another listener")
        if conflicts:
            return changes
        ordered = [change for change in changes if change[0].name not in pending]
        while pending:
            ready = next((name for name in pending if occupied.get(targets[name]) in (None, name)), None)
            if ready is not None:
                ordered.append(pending.pop(ready))
                occupied = {port: owner for port, owner in occupied.items() if owner != ready}
                occupied[targets[ready]] = ready
                continue
            # Free one port in a cycle. Let the kernel select an unused temporary port.
            movable = next((name for name, (iface, _, _) in pending.items() if iface.link
                            and name in occupied.values()), None)
            if movable is None:
                conflicts.append("port cycle between renamed interfaces requires a staged migration")
                return changes
            iface, spec, _ = pending[movable]
            ordered.append((iface, spec, ["temporary_port"]))
            occupied = {port: owner for port, owner in occupied.items() if owner != movable}
        return ordered

    def desired_changes(self, iface, spec):
        changes = []
        if not iface.definition or not iface.definition.matches(spec["definition"]):
            changes.append("definition")
        if not iface.config or not iface.config.matches(spec["config"]):
            changes.append("wireguard_config")
        desired_device, _ = wg_sections(spec["config"])
        if not iface.link:
            previous_device, _ = wg_sections(iface.config.content if iface.config else "")
            if previous_device.get("ListenPort") != desired_device["ListenPort"]:
                changes.append("listen_port")
            return [*changes, "bring_up"]
        if iface.link["mtu"] != spec["mtu"]:
            changes.append("mtu")
        if addresses(iface.link) != {spec["address"]}:
            changes.append("address")
        if "UP" not in iface.link["flags"]:
            changes.append("link_up")
        current = self.command("wg", "showconf", iface.name)
        current_device, _ = wg_sections(current)
        if current_device.get("ListenPort") != desired_device["ListenPort"]:
            changes.append("listen_port")
        if stale_endpoint(current, iface.config.content if iface.config else "", spec["config"]):
            changes.append("endpoint")
        if not same_wg_settings(current, spec["config"]):
            changes.append("wireguard_runtime")
        if iface.ifstate is None:
            changes.append("ifupdown_state")
        return changes

    def register_ifupdown(self, iface):
        # Let ifupdown take its own state lock without running the real stanza's hooks.
        name = iface.name
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.lock.parent) as stanza:
            stanza.write(f"iface {name} inet manual\n")
            stanza.flush()
            self.command("ifup", "--no-scripts", "--interfaces", stanza.name, name)
        if self.state().get(name) != name or self.links().get(name, {}).get("ifindex") != iface.link["ifindex"]:
            raise ReconcileError(f"could not register {name} with ifupdown without replacing the link")

    def clear_ifstate(self, name):
        if name in self.state():
            self.command("ifdown", "--no-scripts", "--interfaces", "/dev/null", name)
            if name in self.state():
                raise ReconcileError(f"ifupdown still records {name} after clearing stale state")

    def take_down(self, iface):
        name = iface.name
        live = self.links().get(name)
        if live and (not iface.link or kind(live) != "wireguard" or live["ifindex"] != iface.link["ifindex"]):
            raise ReconcileError(f"{name} changed since discovery; rerun")
        if live:
            if iface.definition:
                self.command("ifdown", "--force", "--interfaces", str(iface.definition.path), name)
            else:
                self.command("ip", "link", "delete", "dev", name)
            if name in self.links():
                raise ReconcileError(f"{name} is still in the kernel after teardown; configuration retained")
        if VPN_NAME.fullmatch(name):
            self.clear_ifstate(name)

    def retire(self, iface):
        for file in (iface.definition, iface.config):
            if file:
                file.ensure_unchanged()
        self.take_down(iface)
        for file in (iface.config, iface.definition):
            if file:
                file.ensure_unchanged()
                file.path.unlink()

    def persist(self, directory, filename, content, previous):
        path = directory / filename
        if previous:
            previous.ensure_unchanged()
            if previous.matches(content):
                return
        elif os.path.lexists(path):
            raise ReconcileError(f"{filename} appeared since discovery; rerun")
        self.atomic_write(directory, content, path)

    def atomic_write(self, directory, content, destination=None):
        directory.mkdir(mode=0o700, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory, prefix=".vpn-mgt-", suffix=".conf", delete=False) as stream:
            temporary = Path(stream.name)
            try:
                os.fchown(stream.fileno(), os.geteuid(), os.getegid())
                stream.write(content)
                stream.flush()
                if destination:
                    os.replace(temporary, destination)
                else:
                    return temporary
            except BaseException:
                temporary.unlink(missing_ok=True)
                raise
        return destination

    def bring_up(self, name):
        self.clear_ifstate(name)
        try:
            self.command("ifup", "--interfaces", str(self.interfaces_dir / name), name)
            live = self.links().get(name, {})
            if kind(live) != "wireguard" or "UP" not in live.get("flags", []):
                raise ReconcileError(f"ifup did not create an up WireGuard interface for {name}")
        except ReconcileError as error:
            # ifup can fail after pre-up has already created the link.
            if kind(self.links().get(name, {})) == "wireguard":
                try:
                    self.command("ip", "link", "delete", "dev", name)
                    self.clear_ifstate(name)
                except ReconcileError as cleanup_error:
                    raise ReconcileError(f"{error}; recovery also failed: {cleanup_error}") from None
            raise

    def converge(self, iface, spec, changes):
        name = iface.name
        for file in (iface.definition, iface.config):
            if file:
                file.ensure_unchanged()
        live = self.links().get(name, {})
        if live.get("ifindex") != iface.link.get("ifindex") or (live and kind(live) != "wireguard"):
            raise ReconcileError(f"{name} changed since discovery; rerun")
        if "bring_up" not in changes:
            # Apply runtime changes before persisting them so an endpoint change can be retried.
            if "wireguard_runtime" in changes or "endpoint" in changes:
                content = spec["config"]
                if "endpoint" not in changes:
                    content = re.sub(r"^Endpoint[ \t]*=.*(?:\n|$)", "", content, flags=re.MULTILINE)
                # WireGuard only clears manually added values when an explicit zero is supplied.
                current_device, current_peers = wg_sections(self.command("wg", "showconf", name))
                if "FwMark" in current_device:
                    content = content.replace("[Interface]\n", "[Interface]\nFwMark = off\n", 1)
                _, desired_peers = wg_sections(content)
                if any(p.get("PublicKey") == desired_peers[0]["PublicKey"] and "PresharedKey" in p for p in current_peers):
                    content = content.replace("[Peer]\n", "[Peer]\nPresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n", 1)
                temporary = self.atomic_write(self.config_dir, content)
                try:
                    self.command("wg", "syncconf", name, str(temporary))
                finally:
                    temporary.unlink(missing_ok=True)
            if "mtu" in changes:
                self.command("ip", "link", "set", "dev", name, "mtu", str(spec["mtu"]))
            if "address" in changes:
                desired = spec["address"]
                current = addresses(live)
                # Linux cannot add a second prefix for an identical local address reliably.
                same_local = {addr for addr in current - {desired} if addr.split("/")[0] == desired.split("/")[0]}
                for address in sorted(same_local):
                    self.command("ip", "address", "delete", address, "dev", name)
                if desired not in current:
                    self.command("ip", "address", "replace", desired, "dev", name)
                for address in sorted(current - same_local - {desired}):
                    self.command("ip", "address", "delete", address, "dev", name)
            if "link_up" in changes:
                self.command("ip", "link", "set", "dev", name, "up")
        self.persist(self.config_dir, f"{name}.conf", spec["config"], iface.config)
        self.persist(self.interfaces_dir, name, spec["definition"], iface.definition)
        if "bring_up" in changes:
            if name in self.links():
                raise ReconcileError(f"{name} appeared since discovery; rerun")
            self.bring_up(name)
        elif "ifupdown_state" in changes:
            self.register_ifupdown(iface)

    def operation_lock(self, read_only):
        return nullcontext() if read_only else os.fdopen(
            os.open(self.lock, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "w"
        )

    @staticmethod
    def take_lock(handle):
        if handle is not None:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ReconcileError("another VPN reconciliation is running; retry when it finishes") from None

    def bounce(self, specifications, *, report_only=False, check_mode=False):
        names = {spec["name"] for spec in specifications}
        read_only = report_only or check_mode
        with self.operation_lock(read_only) as handle:
            self.take_lock(handle)
            candidates = [iface for iface in self.discover(names, ()) if iface.name in names]
            conflicts = [iface.name for iface in candidates if iface.conflict or not (
                iface.owned_definition and iface.owned_config
            )]
            report = {"conflicts": conflicts, "bounce": []}
            if conflicts:
                return Plan(report, [], [], True), False
            now = time.time()
            selected = []
            for iface in candidates:
                if iface.link:
                    handshakes = self.command("wg", "show", iface.name, "latest-handshakes")
                    latest = max((int(line.split()[-1]) for line in handshakes.splitlines()), default=0)
                    if latest and abs(now - latest) <= 300:
                        continue
                selected.append(iface)
            report["bounce"] = [iface.name for iface in selected]
            if not read_only:
                for iface in selected:
                    iface.definition.ensure_unchanged()
                    iface.config.ensure_unchanged()
                    self.take_down(iface)
                    self.bring_up(iface.name)
            return Plan(report, [], [], False), bool(selected) and not report_only

    def rename(self, source, target, spec, changes):
        for iface in (source, target):
            for file in (iface.definition, iface.config):
                if file:
                    file.ensure_unchanged()
        try:
            self.take_down(source)
            self.converge(target, spec, changes)
        except (OSError, ReconcileError):
            # Keep the source files in place until the replacement is verified.
            for file, path, desired in (
                (target.definition, self.interfaces_dir / target.name, spec["definition"]),
                (target.config, self.config_dir / f"{target.name}.conf", spec["config"]),
            ):
                current = File.read(path)
                if current and current.matches(desired):
                    current.ensure_unchanged()
                    if file:
                        self.atomic_write(path.parent, file.content, path)
                    else:
                        path.unlink()
            if source.link and source.name not in self.links():
                source.definition.ensure_unchanged()
                source.config.ensure_unchanged()
                self.bring_up(source.name)
            raise
        self.retire(source)

    def apply_changes(self, plan):
        renames = plan.renames
        sources = {iface.name for iface in renames.values()}
        for iface in plan.removals:
            if iface.name not in sources:
                self.retire(iface)
        moved = []
        try:
            for iface, spec, changes in plan.desired:
                if changes == ["temporary_port"] or ("listen_port" in changes and iface.link):
                    live = self.links().get(iface.name, {})
                    if live.get("ifindex") != iface.link["ifindex"] or kind(live) != "wireguard":
                        raise ReconcileError(f"{iface.name} changed since discovery; rerun")
                    device, _ = wg_sections(self.command("wg", "showconf", iface.name))
                    moved.append((iface, device["ListenPort"]))
                if changes == ["temporary_port"]:
                    self.command("wg", "set", iface.name, "listen-port", "0")
                elif iface.name in renames:
                    self.rename(renames[iface.name], iface, spec, changes)
                else:
                    self.converge(iface, spec, changes)
        except (OSError, ReconcileError) as error:
            for iface, port in reversed(moved):
                live = self.links().get(iface.name, {})
                if live.get("ifindex") == iface.link["ifindex"] and kind(live) == "wireguard":
                    try:
                        self.command("wg", "set", iface.name, "listen-port", port)
                    except ReconcileError:
                        raise ReconcileError(f"reconciliation failed and could not restore the port for {iface.name}; rerun") from error
            raise

    def reconcile(self, specifications, protected, mode, approved, *, report_only=False, check_mode=False,
                  shared_policy=None):
        read_only = report_only or check_mode
        with self.operation_lock(read_only) as handle:
            self.take_lock(handle)
            plan = self.plan(specifications, protected, mode, approved)
            changed = bool(plan.removals or plan.desired) and not plan.blocked and not report_only
            if not (read_only or plan.blocked):
                if shared_policy is not None:
                    shared_policy.update(self.shared_policy(shared_policy, plan.retained))
                self.apply_changes(plan)
            return plan, changed
