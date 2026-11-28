"""Read-only IPv4 interface and route facts, using native iproute2."""

import asyncio
import json
from dataclasses import dataclass
from ipaddress import IPv4Address

from network_bridge.model import ErrorCode, OperationError
from network_bridge.process import run


@dataclass(frozen=True)
class InterfaceAddress:
    """Observed address and interface flags, not a reachability guarantee."""

    interface: str
    address: str
    prefix: int
    up: bool


@dataclass(frozen=True)
class Route:
    """One concrete IPv4 route returned by the kernel."""

    destination: str
    interface: str
    source: str | None
    gateway: str | None


def parse_addresses(raw: bytes) -> tuple[InterfaceAddress, ...]:
    """Reject malformed facts instead of guessing network identity."""
    try:
        rows = json.loads(raw)
        if not isinstance(rows, list):
            raise ValueError("Not an array")
        result = []
        for row in rows:
            name = row["ifname"]
            if not isinstance(name, str) or not name:
                raise ValueError("Invalid interface")
            for entry in row.get("addr_info", []):
                if entry["family"] == "inet":
                    prefix = entry["prefixlen"]
                    if type(prefix) is not int or not 0 <= prefix <= 32:
                        raise ValueError("Invalid prefix")
                    result.append(
                        InterfaceAddress(
                            name,
                            str(IPv4Address(entry["local"])),
                            prefix,
                            "UP" in row["flags"],
                        )
                    )
        return tuple(result)
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise OperationError(ErrorCode.PATH_UNKNOWN, "Invalid interface facts") from exc


def parse_route(raw: bytes, destination: str) -> Route:
    """Accept only a single concrete route to the requested IPv4 destination."""
    try:
        rows = json.loads(raw)
        if not isinstance(rows, list) or len(rows) != 1:
            raise ValueError("Ambiguous route")
        row = rows[0]
        if row.get("type", "unicast") not in {"unicast", "local"}:
            raise ValueError("Unsupported route type")
        dst = str(IPv4Address(row["dst"]))
        if dst != str(IPv4Address(destination)) or not isinstance(row["dev"], str):
            raise ValueError("Route mismatch")
        source = row.get("prefsrc")
        gateway = row.get("gateway")
        return Route(
            dst,
            row["dev"],
            str(IPv4Address(source)) if source is not None else None,
            str(IPv4Address(gateway)) if gateway is not None else None,
        )
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise OperationError(ErrorCode.PATH_UNKNOWN, "Invalid route facts") from exc


async def _ip(*args: str) -> bytes:
    result = await run(
        ("/usr/sbin/ip", "-j", "-4", *args), asyncio.get_running_loop().time() + 3
    )
    if result.timeout or result.truncated or result.returncode != 0:
        raise OperationError(ErrorCode.PATH_UNKNOWN, "iproute2 query failed")
    return result.stdout


async def addresses() -> tuple[InterfaceAddress, ...]:
    return parse_addresses(await _ip("address", "show"))


async def route_to(destination: str) -> Route:
    destination = str(IPv4Address(destination))
    return parse_route(await _ip("route", "get", destination), destination)
