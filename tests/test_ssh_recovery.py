import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from network_bridge.model import Host, OperationError
from network_bridge.recovery import InstanceLock, RiskJournal, write_risk_records
from network_bridge.ssh import build_argv, write_config


class FoundationTests(unittest.TestCase):
    def test_lock_and_record(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with InstanceLock(root):
                with self.assertRaises(OperationError):
                    with InstanceLock(root):
                        self.fail("Second owner acquired lock")
                write_risk_records(root / "risk.json", "instance", "boot", [])
                self.assertEqual((root / "risk.json").stat().st_mode & 0o777, 0o600)
                with self.assertRaises(OperationError):
                    write_risk_records(
                        root / "risk.json", "instance", "boot", [{}] * 257
                    )
            with InstanceLock(root):
                pass

    def test_pinned_config(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = write_config(
                root / "ssh.conf",
                "nb-test",
                Host("example.test", "dev", 2222),
                "192.0.2.1",
                root / "known_hosts",
            )
            config = path.config.read_text()
            self.assertIn("HostName 192.0.2.1", config)
            self.assertIn('HostKeyAlias "[example.test]:2222"', config)
            self.assertIn("StrictHostKeyChecking yes", config)
            with self.assertRaises(OperationError):
                write_config(
                    root / "bad",
                    "nb-test",
                    Host("x\nProxyCommand bad", "dev"),
                    "192.0.2.1",
                    root / "known_hosts",
                )
            child = replace(path, control=root / "ctl")
            self.assertIn("ProxyCommand=/bin/false", build_argv(child))
            self.assertNotIn("ClearAllForwardings=yes", build_argv(path, "forward"))

    def test_historical_risk_is_not_erased(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            first = RiskJournal(path)
            first.begin("unit-1", "process", {"work": "/tmp/example"}, "Local")
            first.owned("unit-1", "process", {"pid": 123, "starttime": "42"})
            before = first.path.read_bytes()
            next_instance = RiskJournal(path)
            self.assertTrue(next_instance.historical)
            with self.assertRaises(OperationError):
                next_instance.begin("unit-2", "process", {}, "Local")
            self.assertEqual(first.path.read_bytes(), before)
            first.finish("unit-1", "process")
            self.assertFalse(RiskJournal(path).historical)
