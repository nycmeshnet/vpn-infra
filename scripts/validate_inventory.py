"""Validate the peer inventories used by the WireGuard playbooks."""

import argparse
import base64
import binascii
import json
import re
import sys
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, IPv6Address, ip_network
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
ENVIRONMENTS = {
    "dev3": "dev.yaml",
    "prod1": "wireguard_sn3.yaml",
    "prod2": "wireguard_sn10.yaml",
    "prod11": "wireguard_sn11.yaml",
}
REQUIRED = {"NAME", "PORT", "PEER_PUBLIC_KEY", "INTERFACE_ADDRESS"}
INTEGER_FIELDS = {
    "PORT": (1025, 65535),
    "PEER_PERSISTENT_KEEPALIVE": (0, 65535),
    "TX_LENGTH": (100, 1500),
    "COST": (1, 65534),
    "BFD_MULTIPLIER": (1, 255),
}
PROPERTIES = REQUIRED | INTEGER_FIELDS.keys() | {
    "PEER_ALLOWED_IPS", "PEER_ENDPOINT", "NEIGHBORS", "BFD_ENABLE", "BFD_INTERVAL",
}
NAME = re.compile(r"[a-zA-Z0-9]{2,13}")
HOST_LABEL = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")


class InventoryError(ValueError):
    pass


class UniqueKeyLoader(yaml.SafeLoader):
    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict:
        keys = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise InventoryError(f"line {key_node.start_mark.line + 1}: expected a string mapping key")
            if key in keys:
                raise InventoryError(f"line {key_node.start_mark.line + 1}: duplicate YAML mapping key")
            keys.add(key)
        return super().construct_mapping(node, deep=deep)


def load_inventory(path: Path) -> Any:
    try:
        return yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        location = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise InventoryError(f"invalid YAML{location}") from None
    except (OSError, UnicodeError):
        raise InventoryError("could not read inventory") from None


def allocated_ranges(environment: str) -> str:
    path = ROOT / "terraform" / f"{environment}.tfvars"
    matches = re.findall(r'^\s*wg_private_range\s*=\s*"([0-9.,/ ]+)"\s*$', path.read_text(), re.MULTILINE)
    if len(matches) != 1:
        raise InventoryError(f"expected one wg_private_range in {path.name}")
    return matches[0]


def valid_public_key(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 44:
        return False
    try:
        key = base64.b64decode(value, validate=True)
        return len(key) == 32 and base64.b64encode(key).decode("ascii") == value
    except (ValueError, binascii.Error):
        return False


def valid_allowed_ips(value: Any) -> bool:
    if not isinstance(value, str) or '\n' in value or '\r' in value:
        return False
    try:
        for cidr in value.split(","):
            cidr = cidr.strip()
            if not re.search(r"/[0-9]+$", cidr) or "%" in cidr:
                return False
            ip_network(cidr)
    except ValueError:
        return False
    return True


def valid_endpoint(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    host, _, port = value.rpartition(":")
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        return False
    try:
        if host.startswith("[") and host.endswith("]"):
            address, zone, scope = host[1:-1].partition("%")
            return bool(IPv6Address(address)) and (not zone or bool(re.fullmatch(r"[\w.-]+", scope, re.ASCII)))
        if re.fullmatch(r"[0-9.]+", host) and "." in host:
            return bool(IPv4Address(host))
    except ValueError:
        return False
    hostname = host.removesuffix(".")
    return len(hostname) <= 253 and all(HOST_LABEL.fullmatch(label) for label in hostname.split("."))


def valid_bfd_interval(value: Any) -> bool:
    match = re.fullmatch(r"([0-9]{1,10})[ \t]*(us|ms|s)", value) if isinstance(value, str) else None
    if not match:
        return False
    count, unit = match.groups()
    return 1 <= int(count, 10) * {"us": 1, "ms": 1000, "s": 1_000_000}[unit] <= 2**32 - 1


def validate_inventory(data: Any, allocation: str) -> list[str]:
    if not isinstance(data, dict) or not isinstance(data.get("wireguard_configs"), list):
        return ["expected a mapping containing a wireguard_configs list"]
    errors: list[str] = []
    if data.keys() - {"wireguard_configs", "wireguard_protected_interfaces"}:
        errors.append("unknown top-level inventory property")
    peers = data["wireguard_configs"]
    if not peers:
        errors.append("wireguard_configs must contain at least one peer")
    protected = data.get("wireguard_protected_interfaces", [])
    if not isinstance(protected, list) or not all(
        isinstance(name, str) and name.startswith("wg") and NAME.fullmatch(name[2:]) for name in protected
    ) or len(set(protected)) != len(protected):
        errors.append("wireguard_protected_interfaces must be a list of unique wg interface names")
    try:
        ranges = [IPv4Network(cidr.strip()) for cidr in allocation.split(",")]
    except ValueError:
        return [*errors, "invalid server IPv4 allocation"]

    seen: dict[str, dict[Any, int]] = {key: {} for key in ("NAME", "PORT", "PEER_PUBLIC_KEY")}
    networks: list[tuple[int, IPv4Network]] = []
    for index, peer in enumerate(peers, 1):
        label = f"peer {index}"
        if not isinstance(peer, dict):
            errors.append(f"{label}: expected a mapping")
            continue
        name = peer.get("NAME")
        valid_name = isinstance(name, str) and bool(NAME.fullmatch(name))
        if valid_name:
            label += f" (wg{name})"
        for field in sorted(REQUIRED - peer.keys()):
            errors.append(f"{label}: missing {field}")
        if peer.keys() - PROPERTIES:
            errors.append(f"{label}: unknown peer property")

        for field, (minimum, maximum) in INTEGER_FIELDS.items():
            if field in peer and (type(peer[field]) is not int or not minimum <= peer[field] <= maximum):
                errors.append(f"{label}: {field} must be an integer in {minimum}..{maximum}")
        if "NAME" in peer and not valid_name:
            errors.append(f"{label}: NAME must contain 2..13 ASCII letters or digits (the template adds wg)")
        key = peer.get("PEER_PUBLIC_KEY")
        if "PEER_PUBLIC_KEY" in peer and not valid_public_key(key):
            errors.append(f"{label}: PEER_PUBLIC_KEY must be a canonical Base64 encoded 32-byte key")
        for field, value in (("NAME", name), ("PORT", peer.get("PORT")), ("PEER_PUBLIC_KEY", key)):
            if type(value) not in (str, int):
                continue
            previous = seen[field].setdefault(value, index)
            if previous != index:
                errors.append(f"{label}: duplicate {field} (also used by peer {previous})")

        interface = None
        address = peer.get("INTERFACE_ADDRESS")
        if "INTERFACE_ADDRESS" in peer:
            try:
                if not isinstance(address, str) or not re.fullmatch(r"[0-9.]+/(?:[0-9]|[12][0-9]|3[0-2])", address):
                    raise ValueError
                interface = IPv4Interface(address)
            except ValueError:
                errors.append(f"{label}: INTERFACE_ADDRESS must be IPv4 with an explicit /prefix")
        if interface:
            network = interface.network
            if network.prefixlen < 31 and interface.ip in {network.network_address, network.broadcast_address}:
                errors.append(f"{label}: INTERFACE_ADDRESS must be a usable host address")
            if not any(network.subnet_of(block) for block in ranges):
                errors.append(f"{label}: INTERFACE_ADDRESS subnet is outside the server allocation")
            for previous, other in networks:
                if network.overlaps(other):
                    errors.append(f"{label}: INTERFACE_ADDRESS subnet {network} overlaps {other} on peer {previous}")
            networks.append((index, network))
        if "NEIGHBORS" in peer:
            try:
                if not isinstance(peer["NEIGHBORS"], str):
                    raise TypeError
                neighbor = IPv4Address(peer["NEIGHBORS"])
                if interface:
                    network = interface.network
                    if neighbor not in network or neighbor == interface.ip or (
                        network.prefixlen < 31 and neighbor in {network.network_address, network.broadcast_address}
                    ):
                        raise ValueError
            except (TypeError, ValueError):
                errors.append(f"{label}: NEIGHBORS must be an IPv4 address in the interface subnet distinct from the local address")

        for field, check, description in (
            ("PEER_ALLOWED_IPS", valid_allowed_ips, "comma-separated IPv4 or IPv6 CIDRs"),
            ("PEER_ENDPOINT", valid_endpoint, "a hostname or IP followed by :port (bracket IPv6)"),
            ("BFD_ENABLE", lambda value: type(value) is bool, "a YAML boolean"),
            ("BFD_INTERVAL", valid_bfd_interval, "a positive BIRD interval in us, ms or s (up to 4294967295 us)"),
        ):
            if field in peer and not check(peer[field]):
                errors.append(f"{label}: {field} must be {description}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment", choices=ENVIRONMENTS, help="validate one known environment (default: all)")
    parser.add_argument("--file", type=Path, help="validate a specific inventory file")
    parser.add_argument("--range", dest="allocation", help="target allocation for --file, from Terraform inventory")
    parser.add_argument("--emit-json", action="store_true", help="emit the validated inventory for Ansible")
    args = parser.parse_args()
    if bool(args.allocation) != bool(args.file and not args.environment) or (args.emit_json and not args.file):
        parser.error("use --file with either --environment or --range; --emit-json requires --file")
    if args.file and args.environment and args.file.name != ENVIRONMENTS[args.environment]:
        parser.error(f"{args.environment} requires {ENVIRONMENTS[args.environment]}")

    failed = False
    for environment in ([args.environment] if args.environment or args.file else ENVIRONMENTS):
        path = args.file or ROOT / "ansible" / ENVIRONMENTS[environment]
        try:
            inventory = load_inventory(path)
            errors = validate_inventory(inventory, args.allocation or allocated_ranges(environment))
        except (InventoryError, OSError) as error:
            errors = [str(error)]
        if errors:
            print("\n".join(f"{path.name}: {error}" for error in errors), file=sys.stderr)
            failed = True
        elif args.emit_json:
            print(json.dumps(inventory))
        else:
            print(f"{path.name}: {len(inventory['wireguard_configs'])} peers validated")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
