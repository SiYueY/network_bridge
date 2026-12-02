"""Generate the Local DDS tool environment for the active Router config."""

import shlex
from dataclasses import dataclass
from pathlib import Path

from network_bridge.model import ErrorCode, OperationError
from network_bridge.runtime import atomic_private_write, private_directory

_XML = """<?xml version="1.0" encoding="UTF-8"?>
<profiles xmlns="http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles">
  <transport_descriptors>
    <transport_descriptor>
      <transport_id>nb_udp</transport_id>
      <type>UDPv4</type>
      <interfaceWhiteList><address>127.0.0.1</address></interfaceWhiteList>
    </transport_descriptor>
  </transport_descriptors>
  <participant profile_name="network_bridge" is_default_profile="true">
    <rtps>
      <useBuiltinTransports>false</useBuiltinTransports>
      <userTransports><transport_id>nb_udp</transport_id></userTransports>
    </rtps>
  </participant>
</profiles>
"""

_COMMON_UNSET = (
    "ROS_STATIC_PEERS",
    "ROS_DISCOVERY_SERVER",
    "ROS_SUPER_CLIENT",
    "ROS_LOCALHOST_ONLY",
    "ROS_AUTOMATIC_DISCOVERY_RANGE",
    "FASTDDS_BUILTIN_TRANSPORTS",
)


@dataclass(frozen=True)
class EnvFiles:
    shell: str
    xml: str | None


def render_environment(directory: Path, domain: int, loopback_only: bool) -> EnvFiles:
    """Produce one ROS-distribution-neutral environment for Local DDS tools."""
    if (
        not directory.is_absolute()
        or type(domain) is not int
        or not 0 <= domain <= 232
        or type(loopback_only) is not bool
    ):
        raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid ROS environment scope")

    lines = [
        "# Source after your ROS distribution and workspace setup.",
        "export RMW_IMPLEMENTATION=rmw_fastrtps_cpp",
        f"export ROS_DOMAIN_ID={domain}",
    ]
    if loopback_only:
        lines += [
            f"export FASTRTPS_DEFAULT_PROFILES_FILE={shlex.quote(str(directory / 'udp.xml'))}",
            "unset FASTDDS_DEFAULT_PROFILES_FILE",
        ]
    else:
        lines += [
            "unset FASTRTPS_DEFAULT_PROFILES_FILE",
            "unset FASTDDS_DEFAULT_PROFILES_FILE",
        ]
    lines += [f"unset {name}" for name in _COMMON_UNSET]
    return EnvFiles("\n".join(lines) + "\n", _XML if loopback_only else None)


def write_environment(directory: Path, domain: int, loopback_only: bool) -> None:
    files = render_environment(directory, domain, loopback_only)
    private_directory(directory)
    atomic_private_write(directory / "env.sh", files.shell.encode())
    xml = directory / "udp.xml"
    if files.xml is None:
        xml.unlink(missing_ok=True)
    else:
        atomic_private_write(xml, files.xml.encode())


def child_environment(
    directory: Path, domain: int, loopback_only: bool
) -> tuple[dict[str, str], tuple[str, ...]]:
    """Apply the same distribution-neutral environment to one launched shell."""
    render_environment(directory, domain, loopback_only)
    variables = {
        "RMW_IMPLEMENTATION": "rmw_fastrtps_cpp",
        "ROS_DOMAIN_ID": str(domain),
    }
    unset = list(_COMMON_UNSET)
    unset += ["FASTDDS_DEFAULT_PROFILES_FILE"]
    if loopback_only:
        variables["FASTRTPS_DEFAULT_PROFILES_FILE"] = str(directory / "udp.xml")
    else:
        unset.append("FASTRTPS_DEFAULT_PROFILES_FILE")
    return variables, tuple(unset)
