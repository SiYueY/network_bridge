"""Generate private Fast DDS loopback-only tool environments."""

import shlex
from dataclasses import dataclass
from pathlib import Path

from network_bridge.model import ErrorCode, OperationError
from network_bridge.recovery import atomic_private_write, private_directory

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


@dataclass(frozen=True)
class EnvFiles:
    shell: str
    xml: str


def render_environment(directory: Path, domain: int, runtime_profile: str) -> EnvFiles:
    """Produce source-only shell exports and explicit UDP interface profile."""
    if not directory.is_absolute() or type(domain) is not int or not 0 <= domain <= 232:
        raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid ROS environment scope")
    lines = [
        "# Source after your ROS distribution and workspace setup.",
        "export RMW_IMPLEMENTATION=rmw_fastrtps_cpp",
        f"export ROS_DOMAIN_ID={domain}",
        f"export FASTRTPS_DEFAULT_PROFILES_FILE={shlex.quote(str(directory / 'udp.xml'))}",
        "unset ROS_STATIC_PEERS",
    ]
    if runtime_profile == "humble":
        lines += ["export ROS_LOCALHOST_ONLY=0", "unset ROS_AUTOMATIC_DISCOVERY_RANGE"]
    elif runtime_profile == "jazzy":
        lines += [
            "unset ROS_LOCALHOST_ONLY",
            "export ROS_AUTOMATIC_DISCOVERY_RANGE=SUBNET",
        ]
    else:
        raise OperationError(ErrorCode.INVALID_SCOPE, "Unsupported ROS environment")
    return EnvFiles("\n".join(lines) + "\n", _XML)


def write_environment(directory: Path, domain: int, runtime_profile: str) -> None:
    files = render_environment(directory, domain, runtime_profile)
    private_directory(directory)
    atomic_private_write(directory / "udp.xml", files.xml.encode())
    atomic_private_write(directory / "env.sh", files.shell.encode())


def child_environment(
    directory: Path, domain: int, runtime_profile: str
) -> tuple[dict[str, str], tuple[str, ...]]:
    """Apply the same profile as env.sh to one explicitly launched child."""
    render_environment(directory, domain, runtime_profile)
    variables = {
        "RMW_IMPLEMENTATION": "rmw_fastrtps_cpp",
        "ROS_DOMAIN_ID": str(domain),
        "FASTRTPS_DEFAULT_PROFILES_FILE": str(directory / "udp.xml"),
    }
    if runtime_profile == "humble":
        variables["ROS_LOCALHOST_ONLY"] = "0"
        unset = ("ROS_STATIC_PEERS", "ROS_AUTOMATIC_DISCOVERY_RANGE")
    else:
        variables["ROS_AUTOMATIC_DISCOVERY_RANGE"] = "SUBNET"
        unset = ("ROS_STATIC_PEERS", "ROS_LOCALHOST_ONLY")
    return variables, unset
