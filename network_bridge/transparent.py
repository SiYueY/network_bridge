"""Finite read-only checks for the restricted sshuttle IPv4 TCP scope.

This module never tries to interpret the host's complete routing or firewall
policy. Unknown safety means Transparent TCP remains unavailable.
"""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network

from network_bridge.model import ErrorCode, OperationError, Range
from network_bridge.network import addresses


@dataclass(frozen=True)
class ScopeFacts:
    state: str
    reason: str
    protected: tuple[str, ...] = ()


def scope_bounds(scope: Range) -> tuple[IPv4Network, int, int]:
    """Validate one explicit IPv4 TCP CIDR and optional port range."""

    try:
        network = IPv4Network(scope.cidr, strict=True)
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
        or network.prefixlen == 0
        or any(
            network.overlaps(IPv4Network(item))
            for item in ("0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4")
        )
    ):
        raise OperationError(ErrorCode.INVALID_SCOPE, "Unsupported transparent scope")
    return network, first, last


def overlaps(left: Range, right: Range) -> bool:
    """Return whether two explicit TCP scopes can affect the same traffic."""

    a, lo, hi = scope_bounds(left)
    b, other_lo, other_hi = scope_bounds(right)
    return a.overlaps(b) and lo <= other_hi and other_lo <= hi


async def inspect_scope(
    scope: Range,
    protected: tuple[str, ...],
    occupied: tuple[Range, ...] = (),
) -> ScopeFacts:
    """Reject only conflicts that can be determined from finite local facts.

    This deliberately does not parse policy routing, nftables or iptables.
    Passing this check is not authorization to start sshuttle; the ordinary
    user sudo/NAT gate and native cleanup evidence remain separate.
    """

    network, _, _ = scope_bounds(scope)
    local = tuple(item.address for item in await addresses() if item.up)
    protected_all = tuple(dict.fromkeys((*protected, *local)))
    for value in protected_all:
        try:
            if IPv4Address(value) in network:
                return ScopeFacts(
                    "Conflict",
                    "Scope contains a protected or Local address",
                    protected_all,
                )
        except ValueError as exc:
            raise OperationError(
                ErrorCode.PATH_UNKNOWN, "Invalid protected IPv4 fact"
            ) from exc
    if any(overlaps(scope, item) for item in occupied):
        return ScopeFacts(
            "Conflict",
            "Scope intersects an existing protected service",
            protected_all,
        )
    return ScopeFacts(
        "Unknown",
        "No finite conflict found; ordinary-user NAT safety is not qualified",
        protected_all,
    )
