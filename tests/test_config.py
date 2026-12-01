import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from network_bridge.config import load, save, validate
from network_bridge.model import (
    Builtin,
    Config,
    DdsIntent,
    FileIntent,
    Host,
    InternetIntent,
    Mapping,
    NetworkConfig,
    OperationError,
    Range,
    Remote,
    TcpIntent,
    TopicRule,
)


class ConfigTests(unittest.TestCase):
    def sample(self) -> Config:
        return Config(
            1,
            NetworkConfig(
                "direct",
                (("robot", Remote("192.0.2.2", Host("192.0.2.2", "dev"))),),
            ),
            dds=DdsIntent(
                90,
                "192.0.2.1",
                filtering="allowlist",
                allowlist=(TopicRule("rt/lowstate"),),
            ),
        )

    def test_yaml_roundtrip_comment_and_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.yaml"
            config = self.sample()
            stamp = save(path, config)
            self.assertEqual(load(path)[0], config)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

            path.write_text("# retained\n" + path.read_text())
            path.chmod(0o600)
            loaded, stamp = load(path)
            changed = replace(loaded, dds=replace(loaded.dds, trigger="any"))
            stamp = save(path, changed, baseline=stamp)
            self.assertIn("# retained", path.read_text())
            self.assertEqual(load(path)[0], changed)

            path.write_text(path.read_text() + "# external\n")
            with self.assertRaises(OperationError):
                save(path, changed, baseline=stamp)

    def test_complete_schema_roundtrip(self) -> None:
        config = Config(
            1,
            NetworkConfig(
                "bridged",
                (
                    (
                        "robot",
                        Remote("192.0.2.20", Host("robot.internal", "robot", 2222)),
                    ),
                ),
                bridge=Host("bridge.example", "bridge", 2200),
            ),
            dds=DdsIntent(
                90,
                "192.0.2.10",
                loopback_domain=42,
                bridge_wan_ip="198.51.100.10",
                local_wan_ip="198.51.100.20",
                bridge_wan_port=11666,
                local_wan_port=11777,
                filtering="allowlist",
                allowlist=(TopicRule("rt/lowstate", "pkg::msg::dds_::LowState_"),),
                trigger="any",
                builtin_topics=(
                    Builtin(
                        "rt/manual",
                        "pkg::msg::dds_::Manual_",
                        "reliable",
                        "volatile",
                        4,
                        keyed=False,
                    ),
                ),
                history_depth=8,
                threads=2,
            ),
            tcp=TcpIntent(
                ssh_target="bridge",
                ranges=(Range("192.0.2.0/24", 8000, 9000),),
                mappings=(
                    Mapping("local", "robot", "127.0.0.1", 8002, 18002),
                    Mapping("reverse", "bridge", "127.0.0.1", 9000, 19000),
                ),
            ),
            internet=InternetIntent("robot", "proxy", 18080, "127.0.0.1", 7890),
            files=FileIntent(512, "bridge"),
        )
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "complete.yaml"
            stamp = save(path, config)
            loaded, loaded_stamp = load(path)
            self.assertEqual(loaded, config)
            self.assertEqual(loaded_stamp.digest, stamp.digest)

    def test_rejects_unsupported_yaml(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.yaml"
            bad = (
                "schema_version: 1\nschema_version: 1\nnetwork: {topology: direct, remotes: {}}\n",
                "schema_version: 1\nnetwork: &n {topology: direct, remotes: {}}\nx: *n\n",
                "schema_version: 1\nnetwork: !foo {topology: direct, remotes: {}}\n",
                "schema_version: 1\nnetwork: {topology: direct, remotes: {}}\n---\na: 1\n",
                "schema_version: true\nnetwork: {topology: direct, remotes: {}}\n",
                "schema_version: 1\nnetwork: {topology: direct, remotes: {}, unknown: 1}\n",
            )
            for raw in bad:
                with self.subTest(raw=raw):
                    path.write_text(raw)
                    path.chmod(0o600)
                    with self.assertRaises(OperationError):
                        load(path)

    def test_topology_targets_and_symlink(self) -> None:
        host = Host("example.test", "dev")
        invalid = (
            Config(1, NetworkConfig("direct", (), bridge=host)),
            Config(1, NetworkConfig("bridged", ())),
            Config(
                1,
                NetworkConfig("direct", (("local", Remote("192.0.2.1")),)),
            ),
            Config(
                1,
                NetworkConfig(
                    "direct",
                    (
                        ("r", Remote("192.0.2.1")),
                        ("r", Remote("192.0.2.2")),
                    ),
                ),
            ),
        )
        for config in invalid:
            with self.subTest(config=config), self.assertRaises(OperationError):
                validate(config)

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.yaml"
            outside = Path(temp) / "outside"
            outside.write_text("untouched")
            os.symlink(outside, path)
            with self.assertRaises(OperationError):
                save(path, self.sample())
            self.assertEqual(outside.read_text(), "untouched")


if __name__ == "__main__":
    unittest.main()
