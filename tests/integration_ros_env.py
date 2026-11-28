"""Opt-in ROS 2 loopback environment qualification inside an isolated container."""

import os
import socket
import time
from pathlib import Path

import rclpy
from std_msgs.msg import String


def main():
    # Test the actual generated environment with an additional isolated eth0 interface.
    assert Path("/sys/class/net/eth0").exists()
    assert os.environ["ROS_DOMAIN_ID"] == "42"
    rclpy.init()
    node = rclpy.create_node("nb_env_probe")
    seen = []
    pub = node.create_publisher(String, "nb_env_probe", 10)
    sub = node.create_subscription(
        String, "nb_env_probe", lambda msg: seen.append(msg.data), 10
    )
    try:
        end = time.monotonic() + 5
        while time.monotonic() < end and not seen:
            pub.publish(String(data="loopback"))
            rclpy.spin_once(node, timeout_sec=0.1)
        assert seen == ["loopback"] or seen and all(v == "loopback" for v in seen), seen
        owned = {
            os.readlink(p)
            for p in Path("/proc/self/fd").iterdir()
            if p.exists() or p.is_symlink()
            if p.is_symlink()
        }
        inodes = {v[8:-1] for v in owned if v.startswith("socket:[")}
        sockets = []
        for line in Path("/proc/net/udp").read_text().splitlines()[1:]:
            fields = line.split()
            if fields[9] in inodes:
                addr, port = fields[1].split(":")
                sockets.append(
                    (socket.inet_ntoa(bytes.fromhex(addr)[::-1]), int(port, 16))
                )
        print(os.environ["ROS_DISTRO"], "DDS sockets", sockets, flush=True)
        assert sockets and any(a == "127.0.0.1" for a, _ in sockets)
        assert all(a in {"127.0.0.1", "239.255.0.1"} for a, _ in sockets), sockets
        print("ROS loopback native publication/subscription: PASS", flush=True)
    finally:
        node.destroy_subscription(sub)
        node.destroy_publisher(pub)
        node.destroy_node()
        rclpy.shutdown()


if __name__ == "__main__":
    main()
