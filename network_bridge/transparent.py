"""Read-only prerequisites for the restricted native sshuttle IPv4 NAT model.

This module cannot authorize a firewall mutation. Privileged rule evidence and
ordinary-user reentry remain separate prerequisites.
"""

import asyncio
import json
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network

from network_bridge.model import ErrorCode, OperationError, Range
from network_bridge.network import addresses
from network_bridge.process import run


@dataclass(frozen=True)
class ScopeFacts:
    state: str
    reason: str
    routes: tuple[str, ...] = ()


def scope_bounds(scope: Range) -> tuple[IPv4Network, int, int]:
    """Validate the supported static IPv4 scope and normalize its ports."""
    try:
        net = IPv4Network(scope.cidr, strict=True)
    except ValueError as exc:
        raise OperationError(
            ErrorCode.INVALID_SCOPE, "Invalid transparent CIDR"
        ) from exc
    first, last = scope.first_port, scope.last_port
    if first is None and last is None:
        first, last = 1, 65535
    if (
        type(first) is not int
        or type(last) is not int
        or not 1 <= first <= last <= 65535
        or net.prefixlen == 0
        or any(
            net.overlaps(IPv4Network(n))
            for n in ("0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4")
        )
    ):
        raise OperationError(ErrorCode.INVALID_SCOPE, "Unsupported transparent scope")
    return net, first, last


def overlaps(left: Range, right: Range) -> bool:
    a, lo, hi = scope_bounds(left)
    b, other_lo, other_hi = scope_bounds(right)
    return a.overlaps(b) and lo <= other_hi and other_lo <= hi


def classify_scope(
    scope: Range,
    protected: tuple[str, ...],
    occupied: tuple[Range, ...],
    rules: list[dict],
    routes: list[dict],
) -> ScopeFacts:
    """Check finite route partitions, never infer a service identity from routing."""
    net, _, _ = scope_bounds(scope)
    if any(IPv4Address(address) in net for address in protected):
        return ScopeFacts("Conflict", "Scope contains a protected address")
    if any(overlaps(scope, item) for item in occupied):
        return ScopeFacts("Conflict", "Scope intersects an existing protected service")
    default = {(0, "local"), (32766, "main"), (32767, "default")}
    observed = set()
    try:
        for rule in rules:
            if set(rule) <= {"priority", "src", "table"} and rule.get("src") == "all":
                key = (rule["priority"], rule["table"])
                if key in default and key not in observed:
                    observed.add(key)
                    continue
            # Only a positive destination selector provably outside the scope is
            # excluded; negated selectors and arbitrary policy are not interpreted.
            if "dst" in rule and "not" not in rule and "goto" not in rule:
                dst = IPv4Network(
                    f"{rule['dst']}/{rule.get('dstlen', 32)}", strict=False
                )
                if not net.overlaps(dst):
                    continue
            return ScopeFacts(
                "Unknown", "Related policy route is outside the supported model"
            )
        if observed != default:
            return ScopeFacts("Unknown", "Default IPv4 policy rules not established")
        candidates = []
        points = {int(net.network_address), int(net.broadcast_address) + 1}
        for route in routes:
            prefix = IPv4Network(
                "0.0.0.0/0"
                if route.get("dst", "default") == "default"
                else route["dst"]
            )
            if not net.overlaps(prefix):
                continue
            candidates.append((prefix, route))
            points.add(max(int(net.network_address), int(prefix.network_address)))
            points.add(
                min(int(net.broadcast_address), int(prefix.broadcast_address)) + 1
            )
        if len(candidates) > 4096:
            return ScopeFacts("Unknown", "Route fact budget exceeded")
        evidence = set()
        for start in sorted(points)[:-1]:
            matches = [
                (prefix, route)
                for prefix, route in candidates
                if IPv4Address(start) in prefix
            ]
            if not matches:
                return ScopeFacts("Unknown", "A scope partition has no initial route")
            rank = max(
                (prefix.prefixlen, -route.get("metric", 0)) for prefix, route in matches
            )
            best = [
                (prefix, route)
                for prefix, route in matches
                if (prefix.prefixlen, -route.get("metric", 0)) == rank
            ]
            if len(best) != 1:
                return ScopeFacts("Unknown", "Ambiguous best route")
            prefix, route = best[0]
            if (
                route.get("type", "unicast") != "unicast"
                or not route.get("dev")
                or set(route)
                - {
                    "dst",
                    "dev",
                    "gateway",
                    "protocol",
                    "scope",
                    "prefsrc",
                    "metric",
                    "flags",
                    "type",
                }
                or route.get("flags")
                or route["dev"] == "lo"
            ):
                return ScopeFacts("Unknown", "Unsupported or unavailable initial route")
            evidence.add(
                f"{prefix} dev {route['dev']} via {route.get('gateway', 'on-link')}"
            )
        # A route is necessary, never sufficient. No Safe or Natural result is
        # emitted without the real business identity and privileged evidence.
        return ScopeFacts(
            "Unknown",
            "Initial route established; NAT and target evidence required",
            tuple(sorted(evidence)),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise OperationError(
            ErrorCode.PATH_UNKNOWN, "Invalid policy or route facts"
        ) from exc


async def inspect_scope(
    scope: Range, protected: tuple[str, ...], occupied: tuple[Range, ...] = ()
) -> ScopeFacts:
    """Collect only ordinary-user read-only facts; never start a transport."""

    async def query(*args: str) -> list[dict]:
        result = await run(
            ("/usr/sbin/ip", "-j", "-4", *args), asyncio.get_running_loop().time() + 3
        )
        if result.returncode or result.timeout or result.truncated:
            raise OperationError(ErrorCode.PATH_UNKNOWN, "Route facts unavailable")
        try:
            rows = json.loads(result.stdout)
            if not isinstance(rows, list) or not all(
                isinstance(row, dict) for row in rows
            ):
                raise ValueError("Invalid rows")
            return rows
        except ValueError as exc:
            raise OperationError(ErrorCode.PATH_UNKNOWN, "Invalid route facts") from exc

    local, rules, routes = await asyncio.gather(
        addresses(), query("rule", "show"), query("route", "show", "table", "main")
    )
    return classify_scope(
        scope,
        protected + tuple(item.address for item in local),
        occupied,
        rules,
        routes,
    )
