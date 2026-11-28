"""Pure DDS Router v4.0 configuration generation."""

import json
from dataclasses import dataclass
from ipaddress import IPv4Address

from network_bridge.model import DdsIntent, ErrorCode, OperationError


@dataclass(frozen=True)
class RouterConfigs:
    """Rendered Local and Bridge configurations for one generation."""

    local: str | None
    bridge: str | None


def _local(name: str, domain: int, address: str) -> dict:
    return {
        "name": name,
        "kind": "local",
        "domain": domain,
        "transport": "udp",
        "whitelist-interfaces": [address],
    }


def _wan(address: str, port: int, connect: tuple[str, int] | None = None) -> dict:
    result = {
        "name": "wan",
        "kind": "wan",
        "whitelist-interfaces": [address],
        "listening-addresses": [{"ip": address, "port": port, "transport": "udp"}],
    }
    if connect:
        result["connection-addresses"] = [
            {"ip": connect[0], "port": connect[1], "transport": "udp"}
        ]
    return result


def _echo() -> dict:
    return {
        "name": "discovery",
        "kind": "echo",
        "discovery": True,
        "data": False,
        "verbose": False,
    }


def _render(participants: list[dict], policy: DdsIntent, preview: bool) -> str:
    specs = {
        "discovery-trigger": "reader" if preview else policy.trigger,
        "remove-unused-entities": False if preview else policy.reclaim,
    }
    result = {"version": "v4.0", "participants": participants, "specs": specs}
    if not preview:
        for name, rules in (
            ("allowlist", policy.allowlist),
            ("blocklist", policy.blocklist),
        ):
            if rules:
                result[name] = [
                    {"name": r.name, **({"type": r.type} if r.type is not None else {})}
                    for r in rules
                ]
        if policy.history_depth is not None:
            specs["qos"] = {"history-depth": policy.history_depth}
        if policy.threads is not None:
            specs["threads"] = policy.threads
        if policy.builtin_topics:
            result["builtin-topics"] = [
                {"name": r.name, "type": r.type} for r in policy.builtin_topics
            ]
            topics = []
            for r in policy.builtin_topics:
                qos = {
                    "reliability": r.reliability == "reliable",
                    "durability": r.durability == "transient_local",
                    "history-depth": r.history_depth,
                }
                for name in ("keyed", "partitions", "ownership"):
                    if getattr(r, name) is not None:
                        qos[name] = getattr(r, name)
                topics.append({"name": r.name, "type": r.type, "qos": qos})
            result["topics"] = topics
    return json.dumps(result, indent=2) + "\n"


def generate_configs(
    topology: str,
    policy: DdsIntent,
    *,
    preview: bool = False,
    stable_volatile: bool = False,
) -> RouterConfigs:
    """Generate only the participants needed by the explicit operation mode.

    Runtime path, source isolation and user authorization are separate prerequisites.
    """
    # Reuse the persisted schema's DDS validation without constructing a parallel schema.
    from network_bridge.config import validate_dds

    validate_dds(policy)
    if topology not in {"direct", "bridged"}:
        raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid DDS topology")
    if policy.reclaim and not preview and not stable_volatile:
        raise OperationError(
            ErrorCode.INVALID_SCOPE, "Reclaim requires verified volatile scope"
        )
    lan = _local("lan", policy.lan_domain, policy.lan_interface)
    if preview:
        config = _render([lan, _echo()], policy, True)
        return (
            RouterConfigs(config, None)
            if topology == "direct"
            else RouterConfigs(None, config)
        )
    local = _local("local", policy.loopback_domain, "127.0.0.1")
    if topology == "direct":
        return RouterConfigs(_render([lan, local, _echo()], policy, False), None)
    if policy.bridge_wan_ip is None or policy.local_wan_ip is None:
        raise OperationError(ErrorCode.INVALID_SCOPE, "Missing WAN address")
    bridge_ip, local_ip = (
        str(IPv4Address(policy.bridge_wan_ip)),
        str(IPv4Address(policy.local_wan_ip)),
    )
    if bridge_ip == local_ip:
        raise OperationError(ErrorCode.INVALID_SCOPE, "WAN peers must be distinct")
    bridge = [lan, _wan(bridge_ip, policy.bridge_wan_port), _echo()]
    local_participants = [
        local,
        _wan(local_ip, policy.local_wan_port, (bridge_ip, policy.bridge_wan_port)),
    ]
    if policy.reclaim:
        local_participants.append(_echo())
    return RouterConfigs(
        _render(local_participants, policy, False), _render(bridge, policy, False)
    )
