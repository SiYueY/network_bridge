import json
import os
import tempfile
import unittest
from pathlib import Path

from network_bridge.config import load, save
from network_bridge.model import OperationError


class ConfigTests(unittest.TestCase):
    def test_strict_roundtrip(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.json"
            valid = {
                "schema_version": 1,
                "profiles": {
                    "lab": {
                        "topology": "direct",
                        "remotes": {"robot": {"address": "192.0.2.2"}},
                        "dds": {"lan_domain": 90, "lan_interface": "192.0.2.1"},
                    }
                },
            }
            path.write_text(json.dumps(valid))
            path.chmod(0o600)
            config = load(path)
            save(path, config)
            self.assertEqual(load(path), config)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            bad = [
                '{"schema_version":1,"schema_version":1,"profiles":{}}',
                '{"schema_version":true,"profiles":{}}',
                '{"schema_version":NaN,"profiles":{}}',
                '{"schema_version":1,"profiles":{},"unknown":0}',
            ]
            for raw in bad:
                with self.subTest(raw=raw):
                    path.write_text(raw)
                    with self.assertRaises(OperationError):
                        load(path)
            dds = valid["profiles"]["lab"]["dds"]
            for key, val in [
                ("filtering", "allowlist"),
                ("lan_interface", "::1"),
                ("lan_domain", True),
                ("bridge_wan_port", 0),
            ]:
                old = dds.copy()
                dds[key] = val
                path.write_text(json.dumps(valid))
                with self.assertRaises(OperationError):
                    load(path)
                dds.clear()
                dds.update(old)
            path.unlink()
            link = Path(temp) / "outside"
            link.write_text("untouched")
            os.symlink(link, path)
            with self.assertRaises(OperationError):
                save(path, config)
            self.assertEqual(link.read_text(), "untouched")

    def test_topology_and_names(self):
        from network_bridge.config import validate
        from network_bridge.model import Config, Host, Profile, Remote

        h = Host("example.test", "dev")
        for p in (
            Profile("direct", (), bridge=h),
            Profile("bridged", ()),
            Profile("direct", (("local", Remote("192.0.2.1")),)),
            Profile("direct", (("r", Remote("192.0.2.1")), ("r", Remote("192.0.2.2")))),
        ):
            with self.subTest(p=p), self.assertRaises(OperationError):
                validate(Config(1, (("lab", p),)))
