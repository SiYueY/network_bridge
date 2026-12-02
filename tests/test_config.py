import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from network_bridge.config import default_path, load, save, validate
from network_bridge.model import (
    Builtin,
    Config,
    DdsIntent,
    ErrorCode,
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
            stamp = save(path, changed, baseline=stamp, source=stamp)
            self.assertIn("# retained", path.read_text())
            self.assertEqual(load(path)[0], changed)

            path.write_text(path.read_text() + "# external\n")
            with self.assertRaises(OperationError):
                save(path, changed, baseline=stamp, source=stamp)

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
                local_domain=42,
                local_interface="198.51.100.20",
                bridge_wan_ip="198.51.100.10",
                local_wan_ip="198.51.100.20",
                bridge_wan_port=11666,
                local_wan_port=11777,
                filtering="allowlist",
                allowlist=(
                    TopicRule("rt/lowstate", "pkg::msg::dds_::LowState_"),
                    TopicRule("rt/manual", "pkg::msg::dds_::Manual_"),
                ),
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

    def test_default_first_save_and_directory_security(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "xdg"
            with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(root)}):
                path = default_path()
                stamp = save(path, self.sample())
            self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(load(path)[1].digest, stamp.digest)

            shared = Path(temp) / "shared"
            shared.mkdir()
            shared.chmod(0o777)
            with self.assertRaises(OperationError):
                save(shared / "config.yaml", self.sample())

    def test_save_as_preserves_source_document_and_conflicts(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source.yaml"
            target = root / "target.yaml"
            save(source, self.sample())
            source.write_text("# source-comment\n" + source.read_text())
            source.chmod(0o600)
            loaded, source_stamp = load(source)
            changed = replace(loaded, dds=replace(loaded.dds, trigger="any"))

            target_stamp = save(target, changed, source=source_stamp)
            self.assertIn("# source-comment", target.read_text())
            self.assertEqual(load(target)[0], changed)
            self.assertEqual(load(source)[0], loaded)

            target.write_text(target.read_text() + "# external-target\n")
            with self.assertRaises(OperationError):
                save(target, changed, baseline=target_stamp, source=source_stamp)

            other = root / "other.yaml"
            source.write_text(source.read_text() + "# external-source\n")
            with self.assertRaises(OperationError):
                save(other, changed, source=source_stamp)

    def test_save_as_does_not_inherit_target_document(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "target.yaml"
            target.write_text(
                "# unrelated target comment\n" + self._yaml(self.sample())
            )
            target.chmod(0o600)
            _, target_stamp = load(target)
            save(target, self.sample(), baseline=target_stamp, source=None)
            self.assertNotIn("# unrelated target comment", target.read_text())
            self.assertEqual(load(target)[0], self.sample())

    @staticmethod
    def _yaml(config: Config) -> str:
        from io import StringIO

        from network_bridge.config import _document, _yaml

        stream = StringIO()
        _yaml().dump(_document(config), stream)
        return stream.getvalue()

    def test_post_replace_durability_uncertainty_is_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.yaml"
            baseline = save(path, self.sample())
            changed = replace(
                self.sample(), dds=replace(self.sample().dds, trigger="any")
            )
            real_fsync = os.fsync
            calls = 0

            def fail_directory_fsync(fd: int) -> None:
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise OSError("simulated directory fsync failure")
                real_fsync(fd)

            with (
                patch(
                    "network_bridge.config.os.fsync", side_effect=fail_directory_fsync
                ),
                self.assertRaises(OperationError) as caught,
            ):
                save(path, changed, baseline=baseline, source=baseline)
            self.assertEqual(caught.exception.code, ErrorCode.PERSISTENCE_UNCERTAIN)
            self.assertEqual(load(path)[0], changed)

    def test_programmatic_config_uses_strict_scalar_types(self) -> None:
        config = self.sample()
        invalid = (
            replace(config, schema_version=True),
            replace(config, dds=replace(config.dds, history_depth=True)),
            replace(config, dds=replace(config.dds, threads=True)),
            replace(
                config,
                network=NetworkConfig(
                    "direct",
                    (("robot", Remote("192.0.2.2", Host("192.0.2.2", "dev", True))),),
                ),
            ),
            replace(config, files=FileIntent(True, "robot")),
        )
        for candidate in invalid:
            with self.subTest(candidate=candidate), self.assertRaises(OperationError):
                validate(candidate)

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
