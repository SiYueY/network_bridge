import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from network_bridge.model import Host, NetworkConfig, OperationError, Remote
from network_bridge.runtime import InstanceLock, atomic_private_write
from network_bridge.ssh import build_argv, target_paths, write_config


class RuntimeSshTests(unittest.IsolatedAsyncioTestCase):
    def test_instance_lock_and_atomic_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with InstanceLock(root):
                with self.assertRaises(OperationError):
                    with InstanceLock(root):
                        self.fail("Second owner acquired lock")
                atomic_private_write(root / "state", b"value")
                self.assertEqual((root / "state").read_bytes(), b"value")
                self.assertEqual((root / "state").stat().st_mode & 0o777, 0o600)
            with InstanceLock(root):
                pass

    def test_native_hostname_config(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            known = root / "known_hosts"
            known.write_text("")
            known.chmod(0o600)
            path = write_config(
                root / "ssh.conf",
                "nb-test",
                Host("example.test", "dev", 2222),
                known,
            )
            config = path.config.read_text()
            self.assertIn("HostName example.test", config)
            self.assertNotIn("HostKeyAlias", config)
            self.assertIn("StrictHostKeyChecking yes", config)
            with self.assertRaises(OperationError):
                write_config(
                    root / "bad",
                    "nb-test",
                    Host("x\nProxyCommand bad", "dev"),
                    known,
                )
            child = replace(path, control=root / "ctl")
            self.assertIn("ProxyCommand=/bin/false", build_argv(child))
            self.assertNotIn("ClearAllForwardings=yes", build_argv(path, "forward"))
            trust_master = build_argv(child, "master", batch=False, trust=True)
            self.assertIn("StrictHostKeyChecking=ask", trust_master)
            self.assertIn("BatchMode=no", trust_master)
            with self.assertRaises(OperationError):
                build_argv(child, "master", batch=True, trust=True)

    async def test_target_paths_do_not_pre_resolve_hostname(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            network = NetworkConfig(
                "direct",
                (("robot", Remote("192.0.2.10", Host("robot.internal", "dev"))),),
            )
            path, entry = await target_paths(
                network, "robot", root, root / "known_hosts"
            )
            self.assertIsNone(entry)
            self.assertEqual(path.address, "robot.internal")
            self.assertIn("HostName robot.internal", path.config.read_text())


if __name__ == "__main__":
    unittest.main()
